// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/endian.hpp"
#include "core/safe_path.hpp"
#include "crypto/crc32.hpp"
#include "crypto/crypto_backend.hpp"
#include "format/rar5/decoder.hpp"

#include <unrarun/unrarun.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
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
    std::uint64_t comp_info = 0,
    std::optional<std::uint32_t> override_crc = std::nullopt,
    std::optional<std::uint32_t> mtime_unix = std::nullopt,
    std::uint64_t extra_block_flags = 0) {
    const std::uint64_t unp = (override_unpacked == UINT64_MAX) ? payload.size() : override_unpacked;
    const std::uint32_t crc = override_crc.value_or(crc32_bytes(payload));

    std::vector<std::byte> body;
    append_vint(body, 2);
    append_vint(body, 0x02 | extra_block_flags); // data area (+ optional split flags)
    append_vint(body, payload.size());
    std::uint64_t fflags = 0x04; // CRC32 present
    if (mtime_unix.has_value()) {
        fflags |= 0x02; // Unix mtime present
    }
    append_vint(body, fflags);
    append_vint(body, unp);
    append_vint(body, 0); // attributes
    if (mtime_unix.has_value()) {
        append_le32(body, *mtime_unix);
    }
    append_le32(body, crc);
    append_vint(body, comp_info);
    append_vint(body, 0); // host_os
    append_vint(body, name.size());
    for (char c : name) body.push_back(static_cast<std::byte>(c));

    append_rar5_block(archive, body);
    archive.insert(archive.end(), payload.begin(), payload.end());
}

void append_encrypt_header(std::vector<std::byte>& archive, std::uint8_t kdf_log = 4) {
    std::vector<std::byte> body;
    append_vint(body, 4); // kRar5HeaderEncrypt
    append_vint(body, 0);
    append_vint(body, 0); // version 0
    append_vint(body, 0); // eflags 0
    body.push_back(static_cast<std::byte>(kdf_log));
    for (int i = 0; i < 16; ++i) {
        body.push_back(std::byte{0x22});
    }
    append_rar5_block(archive, body);
}

class MemoryPackedInput final : public PackedInput {
public:
    explicit MemoryPackedInput(std::vector<std::byte> data) : data_(std::move(data)) {}

    Result<std::size_t> read(std::span<std::byte> out) override {
        const std::size_t avail = data_.size() - pos_;
        const std::size_t n = std::min(avail, out.size());
        if (n > 0) {
            std::memcpy(out.data(), data_.data() + pos_, n);
            pos_ += n;
        }
        return n;
    }

private:
    std::vector<std::byte> data_;
    std::size_t pos_ = 0;
};

class BitWriter {
public:
    void write_bits(std::uint64_t value, std::uint32_t count) {
        for (std::uint32_t i = count; i > 0; --i) {
            const std::uint8_t bit = static_cast<std::uint8_t>((value >> (i - 1u)) & 1u);
            cur_ = static_cast<std::uint8_t>((cur_ << 1u) | bit);
            ++bits_;
            if (bits_ == 8u) {
                bytes_.push_back(std::byte{cur_});
                cur_ = 0u;
                bits_ = 0u;
            }
        }
    }

    std::pair<std::vector<std::byte>, std::uint8_t> finish() {
        std::vector<std::byte> out = bytes_;
        std::uint8_t valid_last = 8u;
        if (bits_ > 0u) {
            out.push_back(std::byte{static_cast<std::uint8_t>(cur_ << (8u - bits_))});
            valid_last = bits_;
        }
        return {std::move(out), valid_last};
    }

private:
    std::vector<std::byte> bytes_;
    std::uint8_t cur_ = 0u;
    std::uint8_t bits_ = 0u;
};

void write_zero_run(BitWriter& bw, std::size_t count) {
    while (count > 0u) {
        if (count >= 11u) {
            const std::size_t chunk = std::min<std::size_t>(count, 138u);
            bw.write_bits(0b11u, 2u); // level sym 19
            bw.write_bits(static_cast<std::uint64_t>(chunk - 11u), 7u);
            count -= chunk;
        } else {
            const std::size_t chunk = std::min<std::size_t>(count, 10u);
            bw.write_bits(0b10u, 2u); // level sym 18
            bw.write_bits(static_cast<std::uint64_t>(chunk - 3u), 3u);
            count -= chunk;
        }
    }
}

std::vector<std::byte> wrap_rar5_compressed_block(
    const std::vector<std::byte>& payload,
    std::uint8_t valid_bits_in_last_byte,
    bool has_tables = true,
    bool is_last = true) {
    const std::size_t sz = payload.size();
    std::size_t size_bytes = 1u;
    if (sz > 0xFFFFu) {
        size_bytes = 3u;
    } else if (sz > 0xFFu) {
        size_bytes = 2u;
    }
    const std::uint8_t flags = static_cast<std::uint8_t>(
        (has_tables ? 0x80u : 0u) |
        (is_last ? 0x40u : 0u) |
        static_cast<std::uint8_t>((size_bytes - 1u) << 3u) |
        static_cast<std::uint8_t>((valid_bits_in_last_byte - 1u) & 7u));
    std::uint8_t check = static_cast<std::uint8_t>(0x5Au ^ flags);
    std::vector<std::byte> out;
    out.reserve(2u + size_bytes + sz);
    out.push_back(std::byte{flags});
    out.push_back(std::byte{0}); // placeholder for check
    for (std::size_t i = 0; i < size_bytes; ++i) {
        const auto b = static_cast<std::uint8_t>((sz >> (i * 8u)) & 0xFFu);
        check = static_cast<std::uint8_t>(check ^ b);
        out.push_back(std::byte{b});
    }
    out[1] = std::byte{check};
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

class CancellingSink final : public Sink {
public:
    explicit CancellingSink(std::atomic<bool>& flag) : flag_(flag) {}

    VoidResult write(std::span<const std::byte> data) override {
        bytes_seen_ += data.size();
        flag_.store(true, std::memory_order_relaxed);
        return {};
    }

    std::size_t bytes_seen() const noexcept { return bytes_seen_; }

private:
    std::atomic<bool>& flag_;
    std::size_t bytes_seen_ = 0;
};

void write_raw_file(const std::filesystem::path& path, std::string_view contents) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    CHECK(static_cast<bool>(ofs));
    ofs.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    CHECK(static_cast<bool>(ofs));
}

std::size_t count_temp_files(const std::filesystem::path& dir) {
    std::size_t count = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dir)) {
        if (!entry.is_regular_file()) continue;
        const std::string name = entry.path().filename().string();
        if (name.starts_with(".unrarun_tmp_")) {
            ++count;
        }
    }
    return count;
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

void write_bytes_file(const std::filesystem::path& path, std::span<const std::byte> data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    CHECK(static_cast<bool>(ofs));
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    CHECK(static_cast<bool>(ofs));
}

void append_encrypted_stored_file(
    std::vector<std::byte>& archive,
    std::string_view name,
    std::span<const std::byte> ciphertext,
    std::uint64_t unpacked_size,
    std::uint8_t kdf_log,
    std::span<const std::uint8_t, 16> salt,
    std::span<const std::uint8_t, 16> iv,
    std::optional<std::span<const std::uint8_t, 12>> password_check = std::nullopt) {
    std::vector<std::byte> extra_rec;
    append_vint(extra_rec, 1); // EXTRA_CRYPT
    append_vint(extra_rec, 0); // version 0
    append_vint(extra_rec, password_check.has_value() ? 0x01u : 0x00u);
    extra_rec.push_back(static_cast<std::byte>(kdf_log));
    for (std::uint8_t b : salt) extra_rec.push_back(static_cast<std::byte>(b));
    for (std::uint8_t b : iv) extra_rec.push_back(static_cast<std::byte>(b));
    if (password_check.has_value()) {
        for (std::uint8_t b : *password_check) extra_rec.push_back(static_cast<std::byte>(b));
    }

    std::vector<std::byte> extra_area;
    append_vint(extra_area, extra_rec.size());
    extra_area.insert(extra_area.end(), extra_rec.begin(), extra_rec.end());

    std::vector<std::byte> body;
    append_vint(body, 2); // kRar5HeaderFile
    append_vint(body, 0x03); // extra area + data area
    append_vint(body, extra_area.size());
    append_vint(body, ciphertext.size());
    append_vint(body, 0x04); // CRC32 present
    append_vint(body, unpacked_size);
    append_vint(body, 0); // attributes
    append_le32(body, 0u); // placeholder CRC32
    append_vint(body, 0); // comp_info (store)
    append_vint(body, 0); // host_os
    append_vint(body, name.size());
    for (char c : name) body.push_back(static_cast<std::byte>(c));
    body.insert(body.end(), extra_area.begin(), extra_area.end());

    append_rar5_block(archive, body);
    archive.insert(archive.end(), ciphertext.begin(), ciphertext.end());
}

std::vector<std::byte> make_rar5_volume_part(
    bool is_first,
    bool has_next,
    std::string_view file_name,
    std::span<const std::byte> payload,
    std::uint64_t unpacked_size,
    std::uint64_t comp_info,
    bool split_before,
    bool split_after,
    std::uint32_t crc32) {
    auto buf = make_rar5_prefix();

    std::vector<std::byte> main_body;
    append_vint(main_body, 1);
    append_vint(main_body, 0);
    const std::uint64_t aflags = 0x01u | (is_first ? 0u : 0x02u);
    append_vint(main_body, aflags);
    if (!is_first) {
        append_vint(main_body, 1u);
    }
    append_rar5_block(buf, main_body);

    const std::uint64_t split_flags = (split_before ? 0x08u : 0u) | (split_after ? 0x10u : 0u);
    append_stored_file(
        buf,
        file_name,
        payload,
        unpacked_size,
        comp_info,
        crc32,
        std::nullopt,
        split_flags);

    std::vector<std::byte> end_body;
    append_vint(end_body, 5);
    append_vint(end_body, 0);
    append_vint(end_body, has_next ? 0x01u : 0u);
    append_rar5_block(buf, end_body);
    return buf;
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

        // Under generous limit: all 21 entries (21 KiB) succeed (both threads=1 and threads=4)
        for (std::uint32_t threads : {1u, 4u}) {
            OpenOptions opts;
            opts.limits.max_total_unpacked_bytes = 21 * 1024;
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf), opts);
            CHECK(arch.has_value());
            CHECK_EQ(arch->entries().size(), 21u);
            ExtractOptions ex_opts;
            ex_opts.threads = threads;
            CHECK(arch->test_all(ex_opts).has_value());
        }

        // Under 10 KiB and (21 KiB - 1) total limits: stopped cleanly with LimitExceeded
        for (std::uint32_t threads : {1u, 4u}) {
            for (std::uint64_t limit : {std::uint64_t{10 * 1024}, std::uint64_t{21 * 1024 - 1}}) {
                OpenOptions opts;
                opts.limits.max_total_unpacked_bytes = limit;
                auto arch = Archive::open(std::make_shared<MemoryStream>(buf), opts);
                CHECK(arch.has_value());
                ExtractOptions ex_opts;
                ex_opts.threads = threads;
                auto t = arch->test_all(ex_opts);
                CHECK(!t.has_value());
                CHECK_EQ(t.error().code, ErrorCode::LimitExceeded);
            }
        }
    }

    // 3. -oi file-copy pointing to the tail of a solid chain must not double-charge predecessors
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf, 0x04); // solid archive flag
        std::vector<std::byte> pred(4096, std::byte{0x11});
        std::vector<std::byte> tail(1024, std::byte{0x22});
        append_stored_file(buf, "pred.bin", pred, UINT64_MAX, 0x00);
        append_stored_file(buf, "tail.bin", tail, UINT64_MAX, 0x40); // solid member
        for (int i = 0; i < 5; ++i) {
            append_file_copy(buf, "copy_" + std::to_string(i) + ".bin", "tail.bin", tail.size());
        }
        append_end_header(buf);

        const std::uint64_t exact_total = pred.size() + tail.size() + 5u * tail.size(); // 10240 bytes
        for (std::uint32_t threads : {1u, 4u}) {
            OpenOptions ok_opts;
            ok_opts.limits.max_total_unpacked_bytes = exact_total;
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf), ok_opts);
            CHECK(arch.has_value());
            ExtractOptions ex_opts;
            ex_opts.threads = threads;
            CHECK(arch->test_all(ex_opts).has_value());

            OpenOptions tight_opts;
            tight_opts.limits.max_total_unpacked_bytes = exact_total - 1u;
            auto arch_tight = Archive::open(std::make_shared<MemoryStream>(buf), tight_opts);
            CHECK(arch_tight.has_value());
            auto t_tight = arch_tight->test_all(ex_opts);
            CHECK(!t_tight.has_value());
            CHECK_EQ(t_tight.error().code, ErrorCode::LimitExceeded);
        }

        // Parallel extract_all matches byte-for-byte under exact max_total_unpacked_bytes
        {
            unrarun::test::ScopedTempDir tmp("unrarun_oi_solid_par");
            OpenOptions ok_opts;
            ok_opts.limits.max_total_unpacked_bytes = exact_total;
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf), ok_opts);
            CHECK(arch.has_value());
            ExtractOptions ex_opts;
            ex_opts.threads = 4u;
            CHECK(arch->extract_all(tmp.path(), ex_opts).has_value());
            CHECK(unrarun::test::read_file_bytes(tmp.path() / "pred.bin") == pred);
            CHECK(unrarun::test::read_file_bytes(tmp.path() / "tail.bin") == tail);
            for (int i = 0; i < 5; ++i) {
                CHECK(unrarun::test::read_file_bytes(tmp.path() / ("copy_" + std::to_string(i) + ".bin")) == tail);
            }
        }

        // Single read_entry of a -oi copy pointing to solid tail charges only the target bytes
        {
            OpenOptions ok_opts;
            ok_opts.limits.max_total_unpacked_bytes = tail.size();
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf), ok_opts);
            CHECK(arch.has_value());
            auto r = arch->read_entry(2);
            CHECK(r.has_value());
            CHECK(*r == tail);

            OpenOptions tight_opts;
            tight_opts.limits.max_total_unpacked_bytes = tail.size() - 1u;
            auto arch_tight = Archive::open(std::make_shared<MemoryStream>(buf), tight_opts);
            CHECK(arch_tight.has_value());
            auto rt = arch_tight->read_entry(2);
            CHECK(!rt.has_value());
            CHECK_EQ(rt.error().code, ErrorCode::LimitExceeded);
        }
    }

    // 4. Invalid -oi redirect targets (-oi -> -oi, missing, forward) rejected with CorruptHeader
    {
        std::vector<std::byte> payload(16, std::byte{0x5A});

        auto check_corrupt = [](const std::vector<std::byte>& archive_buf) {
            for (std::uint32_t threads : {1u, 4u}) {
                auto arch = Archive::open(std::make_shared<MemoryStream>(archive_buf));
                CHECK(arch.has_value());
                ExtractOptions ex_opts;
                ex_opts.threads = threads;
                auto t = arch->test_all(ex_opts);
                CHECK(!t.has_value());
                CHECK_EQ(t.error().code, ErrorCode::CorruptHeader);
            }
        };

        // -oi -> -oi chain
        {
            auto buf = make_rar5_prefix();
            append_main_header(buf);
            append_stored_file(buf, "base.bin", payload);
            append_file_copy(buf, "copy_a.bin", "base.bin", payload.size());
            append_file_copy(buf, "copy_b.bin", "copy_a.bin", payload.size());
            append_end_header(buf);
            check_corrupt(buf);
        }

        // Missing target
        {
            auto buf = make_rar5_prefix();
            append_main_header(buf);
            append_file_copy(buf, "orphan.bin", "does_not_exist.bin", payload.size());
            append_end_header(buf);
            check_corrupt(buf);
        }

        // Forward target
        {
            auto buf = make_rar5_prefix();
            append_main_header(buf);
            append_file_copy(buf, "early.bin", "later.bin", payload.size());
            append_stored_file(buf, "later.bin", payload);
            append_end_header(buf);
            check_corrupt(buf);
        }
    }

    // 5. Large (> 1 MiB) -oi fan-out target in a solid chain uses streaming FanOutSink accurately
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf, 0x04);
        std::vector<std::byte> pred(4096, std::byte{0x33});
        std::vector<std::byte> big_tail((std::size_t{1} << 20) + 16384u, std::byte{0x44});
        append_stored_file(buf, "pred.bin", pred, UINT64_MAX, 0x00);
        append_stored_file(buf, "big_tail.bin", big_tail, UINT64_MAX, 0x40);
        for (int i = 0; i < 3; ++i) {
            append_file_copy(buf, "big_copy_" + std::to_string(i) + ".bin", "big_tail.bin", big_tail.size());
        }
        append_end_header(buf);

        const std::uint64_t exact_total = pred.size() + big_tail.size() + 3u * big_tail.size();
        {
            OpenOptions ok_opts;
            ok_opts.limits.max_total_unpacked_bytes = exact_total;
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf), ok_opts);
            CHECK(arch.has_value());
            ExtractOptions ex_opts;
            ex_opts.threads = 4u;
            CHECK(arch->test_all(ex_opts).has_value());
        }
        {
            OpenOptions tight_opts;
            tight_opts.limits.max_total_unpacked_bytes = exact_total - 1u;
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf), tight_opts);
            CHECK(arch.has_value());
            ExtractOptions ex_opts;
            ex_opts.threads = 4u;
            auto t = arch->test_all(ex_opts);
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
    std::size_t ran_seeds = 0u;

    for (const auto& [seed_path, pw] : seeds) {
        if (!std::filesystem::exists(seed_path)) {
            std::cout << "[NOTE] missing mutation seed fixture: " << seed_path.string() << "\n";
            continue;
        }
        ++ran_seeds;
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

    if (ran_seeds == 0u) {
        SKIP("no mutation seed fixtures found under third_party/rarchive/tests/data/generated");
    }
}

TEST_CASE("same_volume_split_before_and_misplaced_encrypt_headers") {
    // C2: Same-volume split_before continuation must be rejected with CorruptHeader
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        const std::array<std::byte, 4> payload = {std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        append_stored_file(buf, "first.bin", payload, UINT64_MAX, 0, std::nullopt, std::nullopt, 0x10);
        append_stored_file(buf, "first.bin", payload, UINT64_MAX, 0, std::nullopt, std::nullopt, 0x08);
        append_end_header(buf);

        auto res = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptHeader);
    }

    // C3: Encrypt header placed after main header must be rejected with CorruptHeader
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        append_encrypt_header(buf);
        append_end_header(buf);

        OpenOptions opts;
        opts.password = "pw";
        auto res = Archive::open(std::make_shared<MemoryStream>(std::move(buf)), opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptHeader);
    }

    // C3: Duplicate encrypt headers in one volume must be rejected with CorruptHeader
    {
        auto buf = make_rar5_prefix();
        append_encrypt_header(buf);
        append_encrypt_header(buf);
        append_end_header(buf);

        OpenOptions opts;
        opts.password = "pw";
        auto res = Archive::open(std::make_shared<MemoryStream>(std::move(buf)), opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptHeader);
    }

    // C3: OpenOptions::cancel_flag pre-set to true returns Cancelled
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        append_end_header(buf);

        std::atomic<bool> cancel{true};
        OpenOptions opts;
        opts.cancel_flag = &cancel;
        auto res = Archive::open(std::make_shared<MemoryStream>(std::move(buf)), opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::Cancelled);
    }
}

TEST_CASE("extract_all_atomic_cleanup_and_case_insensitive_dirs") {
    // C5: Bad CRC32 leaves no partial file in empty dir and preserves existing file on overwrite
    {
        const std::string data_str = "hello atomic extraction";
        std::vector<std::byte> payload(data_str.size());
        std::memcpy(payload.data(), data_str.data(), data_str.size());
        const std::uint32_t bad_crc = crc32_bytes(payload) ^ 0xDEADBEEFu;

        auto buf = make_rar5_prefix();
        append_main_header(buf);
        append_stored_file(buf, "target.txt", payload, UINT64_MAX, 0, bad_crc);
        append_end_header(buf);

        // (a) Empty directory -> ChecksumMismatch and target does not exist
        {
            unrarun::test::ScopedTempDir tmp("unrarun_c5_empty");
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf));
            CHECK(arch.has_value());
            auto ex = arch->extract_all(tmp.path());
            CHECK(!ex.has_value());
            CHECK_EQ(ex.error().code, ErrorCode::ChecksumMismatch);
            CHECK(!std::filesystem::exists(tmp.path() / "target.txt"));
            CHECK_EQ(count_temp_files(tmp.path()), 0u);
        }

        // (b) Existing file with overwrite_existing = true -> ChecksumMismatch and original preserved
        {
            unrarun::test::ScopedTempDir tmp("unrarun_c5_overwrite");
            const auto target = tmp.path() / "target.txt";
            write_raw_file(target, "original");

            auto arch = Archive::open(std::make_shared<MemoryStream>(buf));
            CHECK(arch.has_value());
            ExtractOptions opts;
            opts.overwrite_existing = true;
            auto ex = arch->extract_all(tmp.path(), opts);
            CHECK(!ex.has_value());
            CHECK_EQ(ex.error().code, ErrorCode::ChecksumMismatch);
            CHECK(std::filesystem::exists(target));
            const auto after = unrarun::test::read_file_bytes(target);
            const std::string after_str(reinterpret_cast<const char*>(after.data()), after.size());
            CHECK_EQ(after_str, std::string("original"));
            CHECK_EQ(count_temp_files(tmp.path()), 0u);
        }
    }

    // C6: Pre-existing differently cased directory succeeds on Windows/macOS and no-overwrite preserves file
    {
        const std::string data_str = "case test";
        std::vector<std::byte> payload(data_str.size());
        std::memcpy(payload.data(), data_str.data(), data_str.size());

        auto buf = make_rar5_prefix();
        append_main_header(buf);
        append_stored_file(buf, "subdir/hello.txt", payload);
        append_end_header(buf);

        unrarun::test::ScopedTempDir tmp("unrarun_c6_case");
        std::filesystem::create_directory(tmp.path() / "SubDir");

        auto arch = Archive::open(std::make_shared<MemoryStream>(buf));
        CHECK(arch.has_value());
#ifdef _WIN32
        auto ex = arch->extract_all(tmp.path());
        CHECK(ex.has_value());
        CHECK(std::filesystem::exists(tmp.path() / "SubDir" / "hello.txt"));
        CHECK(unrarun::test::read_file_bytes(tmp.path() / "SubDir" / "hello.txt") == payload);

        // Extracting again with overwrite_existing = false fails with IoError without clobbering
        write_raw_file(tmp.path() / "SubDir" / "hello.txt", "keep-me");
        ExtractOptions no_overwrite;
        no_overwrite.overwrite_existing = false;
        auto ex2 = arch->extract_all(tmp.path(), no_overwrite);
        CHECK(!ex2.has_value());
        CHECK_EQ(ex2.error().code, ErrorCode::IoError);
        const auto kept = unrarun::test::read_file_bytes(tmp.path() / "SubDir" / "hello.txt");
        const std::string kept_str(reinterpret_cast<const char*>(kept.data()), kept.size());
        CHECK_EQ(kept_str, std::string("keep-me"));
#else
        auto ex = arch->extract_all(tmp.path());
        CHECK(ex.has_value());
        CHECK(std::filesystem::exists(tmp.path() / "subdir" / "hello.txt"));
        write_raw_file(tmp.path() / "subdir" / "hello.txt", "keep-me");
        ExtractOptions no_overwrite;
        no_overwrite.overwrite_existing = false;
        auto ex2 = arch->extract_all(tmp.path(), no_overwrite);
        CHECK(!ex2.has_value());
        CHECK_EQ(ex2.error().code, ErrorCode::IoError);
        const auto kept = unrarun::test::read_file_bytes(tmp.path() / "subdir" / "hello.txt");
        const std::string kept_str(reinterpret_cast<const char*>(kept.data()), kept.size());
        CHECK_EQ(kept_str, std::string("keep-me"));
#endif
    }
}

TEST_CASE("moved_from_archive_and_extended_reserved_names") {
    // Moved-from Archive must remain safely usable without crashing
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        const std::array<std::byte, 3> payload = {std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
        append_stored_file(buf, "a.txt", payload);
        append_end_header(buf);

        auto opened = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(opened.has_value());
        Archive moved = std::move(*opened);

        CHECK(opened->entries().empty());
        CHECK_EQ(opened->volume_count(), 0u);
        CHECK(!opened->is_solid());
        CHECK(!opened->is_multi_volume());
        CHECK(!opened->has_encrypted_headers());
        CHECK(!opened->needs_password());
        auto r = opened->read_entry(0);
        CHECK(!r.has_value());
        CHECK_EQ(r.error().code, ErrorCode::InvalidArgument);

        CHECK_EQ(moved.entries().size(), 1u);
        CHECK(moved.read_entry(0).has_value());
    }

    // Extended Windows reserved device names
    const std::filesystem::path root = "safe_root";
    CHECK(!resolve_safe_extract_path(root, "CONIN$").has_value());
    CHECK(!resolve_safe_extract_path(root, "conin$.txt").has_value());
    CHECK(!resolve_safe_extract_path(root, "CONOUT$").has_value());
    CHECK(!resolve_safe_extract_path(root, "sub/conout$.log").has_value());
    CHECK(!resolve_safe_extract_path(root, "COM0").has_value());
    CHECK(!resolve_safe_extract_path(root, "LPT0").has_value());
    CHECK(!resolve_safe_extract_path(root, "sub/lpt0.dat").has_value());
    CHECK(!resolve_safe_extract_path(root, "COM\xC2\xB9").has_value());
    CHECK(!resolve_safe_extract_path(root, "LPT\xC2\xB2.txt").has_value());
    CHECK(!resolve_safe_extract_path(root, "COM\xC2\xB3").has_value());
}

TEST_CASE("zero_length_block_and_rar7_align_edge_cases") {
    // 1. Zero-length RAR5 compressed block payload_size == 0 -> CorruptData
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        const std::uint8_t flags = 0xC0u; // tables | last | 1 size byte
        const std::uint8_t check = static_cast<std::uint8_t>(0x5Au ^ flags ^ 0x00u);
        const std::vector<std::byte> zero_block = {std::byte{flags}, std::byte{check}, std::byte{0x00}};
        append_stored_file(buf, "zero.bin", zero_block, 16, 0x80);
        append_end_header(buf);

        auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(arch.has_value());
        auto t = arch->test_all();
        CHECK(!t.has_value());
        CHECK_EQ(t.error().code, ErrorCode::CorruptData);
    }

    // 2. RAR7 (effective_algo == 1) with align_mode == true and dslot == 76 (nb = 37, extra = 33 bits)
    {
        BitWriter bw;
        // level_lens: [1]=2, [2]=2, [18]=2, [19]=2 -> codes: 1=00, 2=01, 18=10, 19=11
        bw.write_bits(0u, 4u);  // [0]=0
        bw.write_bits(2u, 4u);  // [1]=2
        bw.write_bits(2u, 4u);  // [2]=2
        bw.write_bits(15u, 4u); // zero run
        bw.write_bits(13u, 4u); // 13+2 = 15 zeros ([3..17])
        bw.write_bits(2u, 4u);  // [18]=2
        bw.write_bits(2u, 4u);  // [19]=2

        // main (306): [0]=1, [262]=1
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 261u);
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 43u);
        // dist (80): [0]=1, [76]=1
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 75u);
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 3u);
        // align (16): [0]=1, [1]=1 (align_mode = true)
        bw.write_bits(0b00u, 2u);
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 14u);
        // len (44): [0]=1, [1]=1
        bw.write_bits(0b00u, 2u);
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 42u);

        // Symbol stream: main=262 (code 1), dist=76 (code 1), 33 extra bits = 0, align=0 (code 0)
        bw.write_bits(1u, 1u);
        bw.write_bits(1u, 1u);
        bw.write_bits(0u, 33u);
        bw.write_bits(0u, 1u);

        auto [raw, valid_bits] = bw.finish();
        auto block = wrap_rar5_compressed_block(raw, valid_bits);
        MemoryPackedInput inp(std::move(block));
        Rar5Decoder dec;
        DecodeLimits limits;
        ExtractOptions opts;
        auto res = dec.decode_file(
            inp,
            64u,
            false,
            std::uint64_t{128} << 10,
            1u,
            false,
            limits,
            opts,
            [](std::span<const std::byte>) -> VoidResult { return {}; });
        CHECK(!res.has_value());
        CHECK(res.error().code == ErrorCode::CorruptData || res.error().code == ErrorCode::LimitExceeded);
    }

    // 3. Incomplete 4-bit align table: unassigned align code returns CorruptData cleanly
    {
        BitWriter bw;
        // level_lens: [1]=2, [4]=2, [18]=2, [19]=2 -> codes: 1=00, 4=01, 18=10, 19=11
        bw.write_bits(0u, 4u);  // [0]=0
        bw.write_bits(2u, 4u);  // [1]=2
        bw.write_bits(0u, 4u);  // [2]=0
        bw.write_bits(0u, 4u);  // [3]=0
        bw.write_bits(2u, 4u);  // [4]=2
        bw.write_bits(15u, 4u); // zero run
        bw.write_bits(11u, 4u); // 11+2 = 13 zeros ([5..17])
        bw.write_bits(2u, 4u);  // [18]=2
        bw.write_bits(2u, 4u);  // [19]=2

        // main (306): [0]=1, [262]=1
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 261u);
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 43u);
        // dist (80): [0]=1, [10]=1 (nb = 4 >= 4 -> enters align table)
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 9u);
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 69u);
        // align (16): [0]=4, rest 0 (incomplete 4-bit table; align_mode = true)
        bw.write_bits(0b01u, 2u);
        write_zero_run(bw, 15u);
        // len (44): [0]=1, [1]=1
        bw.write_bits(0b00u, 2u);
        bw.write_bits(0b00u, 2u);
        write_zero_run(bw, 42u);

        // Symbol stream: main=262 (code 1), dist=10 (code 1), align=1111 (invalid symbol)
        bw.write_bits(1u, 1u);
        bw.write_bits(1u, 1u);
        bw.write_bits(0b1111u, 4u);

        auto [raw, valid_bits] = bw.finish();
        auto block = wrap_rar5_compressed_block(raw, valid_bits);
        MemoryPackedInput inp(std::move(block));
        Rar5Decoder dec;
        DecodeLimits limits;
        ExtractOptions opts;
        auto res = dec.decode_file(
            inp,
            64u,
            false,
            std::uint64_t{128} << 10,
            1u,
            false,
            limits,
            opts,
            [](std::span<const std::byte>) -> VoidResult { return {}; });
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);
    }
}

TEST_CASE("mid_stream_cancellation_and_preserve_mtime") {
    // 1. Mid-stream cancellation triggered inside Sink::write returns Cancelled (not CorruptData)
    {
        // Use > kBufSize (256 KiB) so copy_stored performs multiple read/write iterations.
        std::vector<std::byte> payload(std::size_t{512} << 10, std::byte{0x7E});
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        append_stored_file(buf, "stream.bin", payload);
        append_end_header(buf);

        auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(arch.has_value());

        std::atomic<bool> cancel{false};
        CancellingSink sink(cancel);
        ExtractOptions opts;
        opts.cancel_flag = &cancel;
        auto ex = arch->extract_entry(0, sink, opts);
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::Cancelled);
        CHECK(sink.bytes_seen() > 0u);
    }

    // 2. preserve_mtime sets extracted file last_write_time within 2 seconds
    {
        constexpr std::uint32_t kTargetUnix = 1718452800u; // 2024-06-15T12:00:00Z
        const std::string data_str = "mtime check";
        std::vector<std::byte> payload(data_str.size());
        std::memcpy(payload.data(), data_str.data(), data_str.size());

        auto buf = make_rar5_prefix();
        append_main_header(buf);
        append_stored_file(buf, "dated.txt", payload, UINT64_MAX, 0, std::nullopt, kTargetUnix);
        append_end_header(buf);

        unrarun::test::ScopedTempDir tmp("unrarun_mtime");
        auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(arch.has_value());
        ExtractOptions opts;
        opts.preserve_mtime = true;
        auto ex = arch->extract_all(tmp.path(), opts);
        CHECK(ex.has_value());

        const auto file_path = tmp.path() / "dated.txt";
        CHECK(std::filesystem::exists(file_path));
        const auto got_file = std::filesystem::last_write_time(file_path);
        const auto now_file = std::filesystem::file_time_type::clock::now();
        const auto now_sys = std::chrono::system_clock::now();
        const auto got_sys =
            now_sys + std::chrono::duration_cast<std::chrono::system_clock::duration>(got_file - now_file);
        const auto got_unix = std::chrono::duration_cast<std::chrono::seconds>(got_sys.time_since_epoch()).count();
        const auto diff = std::llabs(static_cast<long long>(got_unix) - static_cast<long long>(kTargetUnix));
        CHECK(diff <= 2);
    }
}

TEST_CASE("read_entry_respects_unpacked_limits_without_overreserving") {
    std::vector<std::byte> tiny_payload(16, std::byte{0x2A});
    auto buf = make_rar5_prefix();
    append_main_header(buf);
    // Stored header claiming 50 MiB unpacked size (within old 64 MiB reserve threshold, above 4 KiB limit).
    append_stored_file(buf, "claimed_50mb.bin", tiny_payload, std::uint64_t{50} << 20);
    append_end_header(buf);

    {
        OpenOptions opts;
        opts.limits.max_entry_unpacked_bytes = 4096;
        auto arch = Archive::open(std::make_shared<MemoryStream>(buf), opts);
        CHECK(arch.has_value());
        auto res = arch->read_entry(0);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
    }

    {
        // Valid 8 KiB stored entry rejected cleanly when max_total_unpacked_bytes = 4 KiB.
        std::vector<std::byte> eight_kb(8192, std::byte{0x33});
        auto buf2 = make_rar5_prefix();
        append_main_header(buf2);
        append_stored_file(buf2, "eight_kb.bin", eight_kb);
        append_end_header(buf2);

        OpenOptions opts;
        opts.limits.max_total_unpacked_bytes = 4096;
        auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(buf2)), opts);
        CHECK(arch.has_value());
        auto res = arch->read_entry(0);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
    }
}

TEST_CASE("rar5_truncated_encrypted_tail_and_split_continuation_mismatch") {
    // REQ-8: Non-16-byte-aligned encrypted tail must fail with CorruptData (never silently truncate).
    {
        const std::string_view pw = "tail-pw";
        constexpr std::uint8_t kKdfLog = 4u;
        const std::array<std::uint8_t, 16> salt = {
            0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
            0x18u, 0x19u, 0x1Au, 0x1Bu, 0x1Cu, 0x1Du, 0x1Eu, 0x1Fu,
        };
        const std::array<std::uint8_t, 16> iv = {
            0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u,
            0x28u, 0x29u, 0x2Au, 0x2Bu, 0x2Cu, 0x2Du, 0x2Eu, 0x2Fu,
        };
        const auto pw_u8 = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size());
        const auto derived = default_crypto_backend().derive_rar5_keys(pw_u8, salt, kKdfLog, 20u);
        CHECK(derived.has_value());

        const auto chk_hash = default_crypto_backend().sha256(derived->password_check);
        std::array<std::uint8_t, 12> pw_check{};
        std::memcpy(pw_check.data(), derived->password_check.data(), 8u);
        std::memcpy(pw_check.data() + 8u, chk_hash.data(), 4u);

        // 20 bytes = 1 full AES-256 block + 4 trailing unaligned bytes, unpacked_size = 16.
        std::vector<std::byte> ciphertext(20u, std::byte{0xAB});
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        append_encrypted_stored_file(
            buf,
            "trunc_enc.bin",
            ciphertext,
            16u,
            kKdfLog,
            salt,
            iv,
            std::span<const std::uint8_t, 12>(pw_check));
        append_end_header(buf);

        OpenOptions opts;
        opts.password = std::string(pw);
        auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(buf)), opts);
        CHECK(arch.has_value());

        ExtractOptions no_crc;
        no_crc.verify_checksum = false;
        auto res_no_crc = arch->read_entry(0u, no_crc);
        CHECK(!res_no_crc.has_value());
        CHECK_EQ(res_no_crc.error().code, ErrorCode::CorruptData);

        ExtractOptions with_crc;
        with_crc.verify_checksum = true;
        auto res_crc = arch->read_entry(0u, with_crc);
        CHECK(!res_crc.has_value());
        CHECK_EQ(res_crc.error().code, ErrorCode::CorruptData);
    }

    // REQ-9: Multi-volume RAR5 split-file continuation with mismatched metadata -> CorruptHeader.
    {
        const std::array<std::byte, 4> part1_data = {std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'}};
        const std::array<std::byte, 4> part2_data = {std::byte{'E'}, std::byte{'F'}, std::byte{'G'}, std::byte{'H'}};
        const std::array<std::byte, 8> combined = {
            std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'},
            std::byte{'E'}, std::byte{'F'}, std::byte{'G'}, std::byte{'H'},
        };
        const std::uint32_t combined_crc = crc32_bytes(combined);

        struct MismatchCase {
            std::uint64_t part2_unpacked;
            std::uint64_t part2_comp_info;
        };
        const std::array<MismatchCase, 4> cases = {{
            {12u, 0u},                   // mismatched unpacked_size (8 vs 12)
            {8u, 0x80u},                 // mismatched method (0 vs 1)
            {8u, std::uint64_t{1} << 10}, // mismatched dictionary_size (128 KiB vs 256 KiB)
            {8u, 0x40u},                 // mismatched is_solid (false vs true)
        }};

        for (std::size_t idx = 0u; idx < cases.size(); ++idx) {
            unrarun::test::ScopedTempDir tmp("unrarun_rar5_split_mismatch");
            const auto p1 = tmp.path() / "vol.part1.rar";
            const auto p2 = tmp.path() / "vol.part2.rar";
            write_bytes_file(
                p1,
                make_rar5_volume_part(true, true, "split.bin", part1_data, 8u, 0u, false, true, 0u));
            write_bytes_file(
                p2,
                make_rar5_volume_part(
                    false,
                    false,
                    "split.bin",
                    part2_data,
                    cases[idx].part2_unpacked,
                    cases[idx].part2_comp_info,
                    true,
                    false,
                    combined_crc));

            auto arch = Archive::open(p1);
            CHECK(!arch.has_value());
            CHECK_EQ(arch.error().code, ErrorCode::CorruptHeader);
        }

        // Baseline: matching split parts open cleanly and yield combined bytes.
        {
            unrarun::test::ScopedTempDir tmp("unrarun_rar5_split_ok");
            const auto p1 = tmp.path() / "vol.part1.rar";
            const auto p2 = tmp.path() / "vol.part2.rar";
            write_bytes_file(
                p1,
                make_rar5_volume_part(true, true, "split.bin", part1_data, 8u, 0u, false, true, 0u));
            write_bytes_file(
                p2,
                make_rar5_volume_part(false, false, "split.bin", part2_data, 8u, 0u, true, false, combined_crc));

            auto arch = Archive::open(p1);
            CHECK(arch.has_value());
            auto out = arch->read_entry(0u);
            CHECK(out.has_value());
            CHECK_EQ(out->size(), combined.size());
            CHECK(std::equal(combined.begin(), combined.end(), out->begin()));
        }
    }
}

TEST_CASE("rar5_oi_solid_chain_stream_and_extract_all_phase1_reuse") {
    constexpr std::size_t kSmallCopies = 3u;
    constexpr std::size_t kBigCopies = 10u; // > kMaxFanoutBatch (8)

    std::vector<std::byte> pred(4096u, std::byte{0x12});
    std::vector<std::byte> small_target(1024u, std::byte{0x34});
    std::vector<std::byte> big_target((std::size_t{1} << 20) + 8192u);
    for (std::size_t i = 0u; i < big_target.size(); ++i) {
        big_target[i] = static_cast<std::byte>((i * 131u + 17u) & 0xFFu);
    }

    auto buf = make_rar5_prefix();
    append_main_header(buf, 0x04u); // solid archive flag
    append_stored_file(buf, "pred.bin", pred, UINT64_MAX, 0x00u);
    append_stored_file(buf, "small_target.bin", small_target, UINT64_MAX, 0x40u);
    for (std::size_t i = 0u; i < kSmallCopies; ++i) {
        append_file_copy(buf, "small_copy_" + std::to_string(i) + ".bin", "small_target.bin", small_target.size());
    }
    append_stored_file(buf, "big_target.bin", big_target, UINT64_MAX, 0x40u);
    for (std::size_t i = 0u; i < kBigCopies; ++i) {
        append_file_copy(buf, "big_copy_" + std::to_string(i) + ".bin", "big_target.bin", big_target.size());
    }
    append_end_header(buf);

    const std::uint64_t exact_total =
        static_cast<std::uint64_t>(pred.size()) +
        static_cast<std::uint64_t>(1u + kSmallCopies) * static_cast<std::uint64_t>(small_target.size()) +
        static_cast<std::uint64_t>(1u + kBigCopies) * static_cast<std::uint64_t>(big_target.size());
    const std::size_t total_entries = 1u + (1u + kSmallCopies) + (1u + kBigCopies);

    struct HashSink final : Sink {
        std::uint32_t crc = 0u;
        std::uint64_t bytes = 0u;
        VoidResult write(std::span<const std::byte> data) override {
            crc = crc32_update(crc, data);
            bytes += static_cast<std::uint64_t>(data.size());
            return {};
        }
    };

    const std::uint32_t pred_crc = crc32_bytes(pred);
    const std::uint32_t small_crc = crc32_bytes(small_target);
    const std::uint32_t big_crc = crc32_bytes(big_target);

    // 1. extract_stream(): exact budget verifies every entry byte-count and CRC32.
    {
        OpenOptions ok_opts;
        ok_opts.limits.max_total_unpacked_bytes = exact_total;
        auto arch = Archive::open(std::make_shared<MemoryStream>(buf), ok_opts);
        CHECK(arch.has_value());
        CHECK_EQ(arch->entries().size(), total_entries);

        std::vector<HashSink> sinks(total_entries);
        std::size_t ended = 0u;
        auto st = arch->extract_stream(
            [&](std::size_t idx, const EntryInfo&) -> Result<Sink*> {
                return &sinks[idx];
            },
            [&](std::size_t, const EntryInfo&) -> VoidResult {
                ++ended;
                return {};
            });
        CHECK(st.has_value());
        CHECK_EQ(ended, total_entries);
        CHECK_EQ(sinks[0].bytes, pred.size());
        CHECK_EQ(sinks[0].crc, pred_crc);
        for (std::size_t idx = 1u; idx <= 1u + kSmallCopies; ++idx) {
            CHECK_EQ(sinks[idx].bytes, small_target.size());
            CHECK_EQ(sinks[idx].crc, small_crc);
        }
        for (std::size_t idx = 2u + kSmallCopies; idx < total_entries; ++idx) {
            CHECK_EQ(sinks[idx].bytes, big_target.size());
            CHECK_EQ(sinks[idx].crc, big_crc);
        }
    }

    // 2. extract_stream(): (exact_total - 1) fails with LimitExceeded.
    {
        OpenOptions tight_opts;
        tight_opts.limits.max_total_unpacked_bytes = exact_total - 1u;
        auto arch = Archive::open(std::make_shared<MemoryStream>(buf), tight_opts);
        CHECK(arch.has_value());
        HashSink sink;
        auto st = arch->extract_stream(
            [&](std::size_t, const EntryInfo&) -> Result<Sink*> {
                sink.crc = 0u;
                sink.bytes = 0u;
                return &sink;
            });
        CHECK(!st.has_value());
        CHECK_EQ(st.error().code, ErrorCode::LimitExceeded);
    }

    // 3. extract_all(threads=4): exercises Phase 1 disk-reuse hook on >1 MiB target with >8 copies.
    {
        unrarun::test::ScopedTempDir tmp("unrarun_oi_reuse_ok");
        OpenOptions ok_opts;
        ok_opts.limits.max_total_unpacked_bytes = exact_total;
        auto arch = Archive::open(std::make_shared<MemoryStream>(buf), ok_opts);
        CHECK(arch.has_value());
        ExtractOptions ex_opts;
        ex_opts.threads = 4u;
        CHECK(arch->extract_all(tmp.path(), ex_opts).has_value());

        CHECK(unrarun::test::read_file_bytes(tmp.path() / "pred.bin") == pred);
        CHECK(unrarun::test::read_file_bytes(tmp.path() / "small_target.bin") == small_target);
        for (std::size_t i = 0u; i < kSmallCopies; ++i) {
            CHECK(unrarun::test::read_file_bytes(tmp.path() / ("small_copy_" + std::to_string(i) + ".bin")) == small_target);
        }
        CHECK(unrarun::test::read_file_bytes(tmp.path() / "big_target.bin") == big_target);
        for (std::size_t i = 0u; i < kBigCopies; ++i) {
            CHECK(unrarun::test::read_file_bytes(tmp.path() / ("big_copy_" + std::to_string(i) + ".bin")) == big_target);
        }
    }

    // 4. extract_all(threads=4): (exact_total - 1) fails with LimitExceeded.
    {
        unrarun::test::ScopedTempDir tmp("unrarun_oi_reuse_tight");
        OpenOptions tight_opts;
        tight_opts.limits.max_total_unpacked_bytes = exact_total - 1u;
        auto arch = Archive::open(std::make_shared<MemoryStream>(buf), tight_opts);
        CHECK(arch.has_value());
        ExtractOptions ex_opts;
        ex_opts.threads = 4u;
        auto ex = arch->extract_all(tmp.path(), ex_opts);
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::LimitExceeded);
    }
}

TEST_CASE("archive_verify_password_honors_cancel_flag_without_password_check") {
    class MidReadCancelStream final : public SeekableStream {
    public:
        MidReadCancelStream(std::vector<std::byte> bytes, std::atomic<bool>& cancel)
            : inner_(std::move(bytes)), cancel_(cancel) {}

        void arm() noexcept { armed_.store(true, std::memory_order_release); }

        Result<std::size_t> read(std::span<std::byte> out) override {
            if (armed_.load(std::memory_order_acquire)) {
                cancel_.store(true, std::memory_order_release);
            }
            return inner_.read(out);
        }

        VoidResult seek(std::uint64_t offset) override { return inner_.seek(offset); }
        Result<std::uint64_t> tell() const override { return inner_.tell(); }
        Result<std::uint64_t> size() const override { return inner_.size(); }

    private:
        MemoryStream inner_;
        std::atomic<bool>& cancel_;
        std::atomic<bool> armed_{false};
    };

    constexpr std::uint8_t kKdfLog = 4u;
    const std::array<std::uint8_t, 16> salt = {
        0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u, 0x37u, 0x38u,
        0x39u, 0x3Au, 0x3Bu, 0x3Cu, 0x3Du, 0x3Eu, 0x3Fu, 0x40u,
    };
    const std::array<std::uint8_t, 16> iv = {
        0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u, 0x48u,
        0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu, 0x50u,
    };
    std::vector<std::byte> ciphertext(65536u, std::byte{0x5Cu});

    auto buf = make_rar5_prefix();
    append_main_header(buf);
    // Encrypted entry WITHOUT password_check so verify_password() must probe-decode.
    append_encrypted_stored_file(buf, "nocheck.bin", ciphertext, ciphertext.size(), kKdfLog, salt, iv, std::nullopt);
    append_end_header(buf);

    // 1. Pre-cancelled flag stops immediately.
    {
        OpenOptions opts;
        opts.password = "pw";
        auto arch = Archive::open(std::make_shared<MemoryStream>(buf), opts);
        CHECK(arch.has_value());
        std::atomic<bool> cancel{true};
        auto res = arch->verify_password(&cancel);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::Cancelled);
    }

    // 2. Mid-probe cancellation during stream read propagates Cancelled.
    {
        std::atomic<bool> cancel{false};
        auto stream = std::make_shared<MidReadCancelStream>(buf, cancel);
        OpenOptions opts;
        opts.password = "pw";
        auto arch = Archive::open(stream, opts);
        CHECK(arch.has_value());
        stream->arm();
        auto res = arch->verify_password(&cancel);
        CHECK(cancel.load(std::memory_order_acquire));
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::Cancelled);
    }
}

UNRARUN_TEST_MAIN()

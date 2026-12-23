// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/endian.hpp"
#include "crypto/crc32.hpp"
#include "crypto/crypto_backend.hpp"
#include "crypto/rar_legacy_crypto.hpp"
#include "format/rar4/bit_input.hpp"
#include "format/rar4/filters.hpp"
#include "format/rar4/headers.hpp"
#include "format/rar4/ppmd.hpp"
#include "format/rar4/rar4_reader.hpp"
#include "format/rar4/unpack29.hpp"

#include <unrarun/unrarun.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace unrarun;
using namespace unrarun::detail;
using namespace unrarun::detail::rar4;

namespace {

class SpanByteSource final : public Rar4ByteSource {
public:
    explicit SpanByteSource(std::span<const std::uint8_t> data) noexcept : data_(data) {}

    Result<std::size_t> read(std::span<std::uint8_t> out) override {
        const std::size_t rem = data_.size() - pos_;
        const std::size_t n = std::min(rem, out.size());
        if (n > 0) {
            std::memcpy(out.data(), data_.data() + pos_, n);
            pos_ += n;
        }
        return n;
    }

private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

std::filesystem::path rar4_data_dir() {
    return unrarun::test::rarchive_data_dir() / "rar4";
}

void write_le16_u8(std::uint8_t* p, std::uint16_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v & 0xFFu);
    p[1] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
}

void stamp_header_crc16(std::vector<std::uint8_t>& block) noexcept {
    const std::uint32_t crc = crc32_bytes(std::span<const std::uint8_t>(block.data() + 2, block.size() - 2));
    write_le16_u8(block.data(), static_cast<std::uint16_t>(crc & 0xFFFFu));
}

std::vector<std::uint8_t> make_synthetic_file_header(
    std::uint16_t flags,
    std::uint8_t method_byte,
    std::uint32_t dos_time,
    std::span<const std::uint8_t> name_bytes,
    std::span<const std::uint8_t> ext_time = {}) {
    std::vector<std::uint8_t> b;
    const std::size_t total = 32u + name_bytes.size() +
                              ((flags & kFileFlagSalt) != 0u ? 8u : 0u) +
                              ext_time.size();
    b.resize(total, 0u);
    b[2] = kBlockFile;
    write_le16_u8(b.data() + 3, flags);
    write_le16_u8(b.data() + 5, static_cast<std::uint16_t>(total));
    write_le32_u8(b.data() + 7, 16u);   // pack size
    write_le32_u8(b.data() + 11, 32u);  // unp size
    b[15] = kHostOsUnix;
    write_le32_u8(b.data() + 16, 0x12345678u); // crc
    write_le32_u8(b.data() + 20, dos_time);
    b[24] = 29u; // unpack version
    b[25] = method_byte;
    write_le16_u8(b.data() + 26, static_cast<std::uint16_t>(name_bytes.size()));
    write_le32_u8(b.data() + 28, 0x000081A4u); // regular file 0644
    std::size_t off = 32u;
    if (!name_bytes.empty()) {
        std::memcpy(b.data() + off, name_bytes.data(), name_bytes.size());
        off += name_bytes.size();
    }
    if ((flags & kFileFlagSalt) != 0u) {
        off += 8u;
    }
    if (!ext_time.empty()) {
        std::memcpy(b.data() + off, ext_time.data(), ext_time.size());
    }
    stamp_header_crc16(b);
    return b;
}

class MsbBitWriter {
public:
    void write(std::uint32_t value, unsigned bits) {
        for (unsigned i = bits; i > 0u; --i) {
            cur_ = static_cast<std::uint8_t>(
                (static_cast<std::uint32_t>(cur_) << 1u) | ((value >> (i - 1u)) & 1u));
            ++used_;
            if (used_ == 8u) {
                bytes_.push_back(cur_);
                cur_ = 0u;
                used_ = 0u;
            }
        }
    }

    std::vector<std::uint8_t> finish() {
        if (used_ > 0u) {
            bytes_.push_back(static_cast<std::uint8_t>(cur_ << (8u - used_)));
            cur_ = 0u;
            used_ = 0u;
        }
        return bytes_;
    }

private:
    std::vector<std::uint8_t> bytes_;
    std::uint8_t cur_ = 0u;
    unsigned used_ = 0u;
};

std::vector<std::uint8_t> from_hex_u8(std::string_view hex) {
    auto nibble = [](char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
        return 0u;
    };
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2u);
    for (std::size_t i = 0; i + 1u < hex.size(); i += 2u) {
        out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4u) | nibble(hex[i + 1u])));
    }
    return out;
}

std::vector<std::byte> make_legacy_encrypted_stored_rar(
    std::uint8_t unpack_version,
    std::string_view filename,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> ciphertext) {
    std::vector<std::uint8_t> arch;
    arch.insert(
        arch.end(),
        unrarun::detail::rar4::kRar4Signature.begin(),
        unrarun::detail::rar4::kRar4Signature.end());

    // Main header (0x73), 13 bytes
    std::vector<std::uint8_t> main_hdr(13u, 0u);
    main_hdr[2] = kBlockMain;
    write_le16_u8(main_hdr.data() + 3, 0u);
    write_le16_u8(main_hdr.data() + 5, 13u);
    stamp_header_crc16(main_hdr);
    arch.insert(arch.end(), main_hdr.begin(), main_hdr.end());

    // File header (0x74), stored (0x30) + encrypted (kFileFlagPassword)
    std::vector<std::uint8_t> file_hdr(32u + filename.size(), 0u);
    file_hdr[2] = kBlockFile;
    write_le16_u8(file_hdr.data() + 3, kFileFlagPassword);
    write_le16_u8(file_hdr.data() + 5, static_cast<std::uint16_t>(file_hdr.size()));
    write_le32_u8(file_hdr.data() + 7, static_cast<std::uint32_t>(ciphertext.size()));
    write_le32_u8(file_hdr.data() + 11, static_cast<std::uint32_t>(plaintext.size()));
    file_hdr[15] = kHostOsUnix;
    write_le32_u8(file_hdr.data() + 16, crc32_bytes(plaintext));
    write_le32_u8(file_hdr.data() + 20, 0u);
    file_hdr[24] = unpack_version;
    file_hdr[25] = 0x30u; // store
    write_le16_u8(file_hdr.data() + 26, static_cast<std::uint16_t>(filename.size()));
    write_le32_u8(file_hdr.data() + 28, 0x000081A4u);
    std::memcpy(file_hdr.data() + 32u, filename.data(), filename.size());
    stamp_header_crc16(file_hdr);
    arch.insert(arch.end(), file_hdr.begin(), file_hdr.end());

    arch.insert(arch.end(), ciphertext.begin(), ciphertext.end());

    // End-of-archive header (0x7B), 7 bytes
    std::vector<std::uint8_t> end_hdr(7u, 0u);
    end_hdr[2] = kBlockEnd;
    write_le16_u8(end_hdr.data() + 3, 0u);
    write_le16_u8(end_hdr.data() + 5, 7u);
    stamp_header_crc16(end_hdr);
    arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());

    std::vector<std::byte> out(arch.size());
    std::memcpy(out.data(), arch.data(), arch.size());
    return out;
}

} // namespace

TEST_CASE("rar4_headers_malformed_truncated_crc_method_and_time") {
    // Truncated raw block header (< 7 bytes)
    {
        const std::array<std::uint8_t, 5> short_buf = {0, 0, kBlockMain, 0, 0};
        CHECK(!parse_raw_block_header(short_buf).has_value());
    }

    // Invalid compression method byte (not in 0x30..0x35)
    {
        const std::array<std::uint8_t, 4> name = {'a', '.', 't', 'x'};
        auto hdr = make_synthetic_file_header(0u, 0x36u, 0u, name);
        CHECK(verify_block_crc16(hdr));
        auto parsed = parse_file_header(hdr);
        CHECK(!parsed.has_value());
        CHECK_EQ(parsed.error().code, ErrorCode::CorruptHeader);
    }

    // Bad CRC16 detected cleanly
    {
        const std::array<std::uint8_t, 4> name = {'a', '.', 't', 'x'};
        auto hdr = make_synthetic_file_header(0u, 0x30u, 0u, name);
        CHECK(verify_block_crc16(hdr));
        hdr[10] ^= 0x01u;
        CHECK(!verify_block_crc16(hdr));
    }

    // Truncated file header (< declared head_size / < kMinFileHeaderSize)
    {
        const std::array<std::uint8_t, 20> tiny = {
            0, 0, kBlockFile, 0, 0, 32, 0,
        };
        CHECK(!parse_file_header(tiny).has_value());
    }

    // Malformed / truncated 0x200 Unicode name encodings must fail safely or sanitize to valid UTF-8
    {
        const std::array<std::uint8_t, 3> trunc_enc = {'a', 0x00u, 0x00u};
        auto r1 = decode_rar4_unicode_name(trunc_enc);
        CHECK(r1.has_value());
        CHECK(!r1->empty());

        const std::array<std::uint8_t, 6> bad_flags = {'x', 0x00u, 0x01u, 0xC0u, 0xFFu, 0xFFu};
        auto r2 = decode_rar4_unicode_name(bad_flags);
        CHECK(r2.has_value());

        const std::array<std::uint8_t, 0> empty_name{};
        auto r3 = decode_rar4_unicode_name(empty_name);
        CHECK(r3.has_value());
        CHECK(r3->empty());

        // Lone high surrogate (0xD800) in mode 2 (two-byte UTF-16LE) must not crash or emit invalid UTF-8
        const std::array<std::uint8_t, 6> lone_surr = {'?', 0x00u, 0x00u, 0x80u, 0x00u, 0xD8u};
        auto r4 = decode_rar4_unicode_name(lone_surr);
        CHECK(r4.has_value());
        CHECK(!r4->empty());
    }

    // Extreme / invalid DOS timestamps return nullopt without UB
    {
        CHECK(!dos_time_to_unix(0u).has_value());
        // Month 15, day 31
        CHECK(!dos_time_to_unix((20u << 25u) | (15u << 21u) | (31u << 16u)).has_value());
        // Month 2, day 30
        CHECK(!dos_time_to_unix((20u << 25u) | (2u << 21u) | (30u << 16u)).has_value());
        // Hour 24, minute 60, second 60
        CHECK(!dos_time_to_unix((20u << 25u) | (1u << 21u) | (1u << 16u) | (24u << 11u)).has_value());
        CHECK(!dos_time_to_unix((20u << 25u) | (1u << 21u) | (1u << 16u) | (60u << 5u)).has_value());
        CHECK(!dos_time_to_unix((20u << 25u) | (1u << 21u) | (1u << 16u) | 30u).has_value());

        // Valid leap day 2024-02-29 12:34:56
        const std::uint32_t leap =
            (44u << 25u) | (2u << 21u) | (29u << 16u) | (12u << 11u) | (34u << 5u) | 28u;
        const auto t = dos_time_to_unix(leap);
        CHECK(t.has_value());
        CHECK_EQ(t->second, 0u);
    }

    // Extended time carry overflow safety
    {
        std::optional<std::int64_t> sec;
        std::uint32_t ns = 0;
        const std::uint32_t base =
            (44u << 25u) | (1u << 21u) | (1u << 16u) | (0u << 11u) | (0u << 5u) | 0u;
        // flags: present (0x8) | odd second (0x4) | 3 extra bytes (0x3) -> 0xF000
        const std::array<std::uint8_t, 5> ext = {0x00u, 0xF0u, 0xFFu, 0xFFu, 0xFFu};
        parse_rar4_ext_time(ext, base, sec, ns);
        CHECK(sec.has_value());
        CHECK(ns < 1000000000u);
    }
}

TEST_CASE("rar4_filters_reject_custom_vm_and_invalid_params") {
    // Empty and non-standard bytecode MUST be rejected (returns std::nullopt).
    CHECK(!identify_rar4_standard_filter({}).has_value());

    std::vector<std::uint8_t> custom_vm = {0x01u, 0x02u, 0x03u, 0x04u, 0x05u};
    std::uint8_t x = 0;
    for (std::uint8_t b : custom_vm) x ^= b;
    custom_vm.push_back(x); // Make XOR checksum pass so only CRC/size rejects it.
    CHECK(!identify_rar4_standard_filter(custom_vm).has_value());

    // Wrong length/CRC even with XOR == 0 for each standard filter size.
    for (const std::size_t sz : {29u, 53u, 57u, 120u, 149u, 216u}) {
        std::vector<std::uint8_t> fake(sz, 0xAAu);
        if ((sz & 1u) != 0u) {
            fake.back() = 0x00u;
        }
        CHECK(!identify_rar4_standard_filter(fake).has_value());
    }

    // Invalid register parameters for Delta, Rgb, Audio must return CorruptData.
    std::vector<std::uint8_t> buf(64, 0u);
    {
        const std::array<std::uint32_t, 7> r_zero = {0u, 0u, 0u, 0u, 0u, 0u, 0u};
        const auto res = apply_rar4_standard_filter(Rar4FilterKind::Delta, buf, 0u, r_zero);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);

        const std::array<std::uint32_t, 7> r_big = {1025u, 0u, 0u, 0u, 0u, 0u, 0u};
        const auto res2 = apply_rar4_standard_filter(Rar4FilterKind::Delta, buf, 0u, r_big);
        CHECK(!res2.has_value());
        CHECK_EQ(res2.error().code, ErrorCode::CorruptData);
    }
    {
        const std::array<std::uint32_t, 7> r_small = {2u, 0u, 0u, 0u, 0u, 0u, 0u};
        const auto res = apply_rar4_standard_filter(Rar4FilterKind::Rgb, buf, 0u, r_small);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);

        const std::array<std::uint32_t, 7> r_pos = {6u, 3u, 0u, 0u, 0u, 0u, 0u};
        const auto res2 = apply_rar4_standard_filter(Rar4FilterKind::Rgb, buf, 0u, r_pos);
        CHECK(!res2.has_value());
        CHECK_EQ(res2.error().code, ErrorCode::CorruptData);

        // R-18: regs[0] near UINT32_MAX must not wrap width + 3 on 32-bit platforms.
        for (const std::uint32_t bad_r0 : {0xFFFFFFFDu, 0xFFFFFFFEu, 0xFFFFFFFFu, static_cast<std::uint32_t>(buf.size() + 4u)}) {
            const std::array<std::uint32_t, 7> r_ovf = {bad_r0, 0u, 0u, 0u, 0u, 0u, 0u};
            const auto res3 = apply_rar4_standard_filter(Rar4FilterKind::Rgb, buf, 0u, r_ovf);
            CHECK(!res3.has_value());
            CHECK_EQ(res3.error().code, ErrorCode::CorruptData);
        }
    }
    {
        const std::array<std::uint32_t, 7> r_zero = {0u, 0u, 0u, 0u, 0u, 0u, 0u};
        const auto res = apply_rar4_standard_filter(Rar4FilterKind::Audio, buf, 0u, r_zero);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);

        const std::array<std::uint32_t, 7> r_big = {129u, 0u, 0u, 0u, 0u, 0u, 0u};
        const auto res2 = apply_rar4_standard_filter(Rar4FilterKind::Audio, buf, 0u, r_big);
        CHECK(!res2.has_value());
        CHECK_EQ(res2.error().code, ErrorCode::CorruptData);
    }
}

TEST_CASE("rar4_ppmd_memory_limit_enforced_before_alloc") {
    // Synthetic PPMd header requesting reset (0x20), order = 8 (7), mem = 64 MiB (max_mb = 63).
    const std::array<std::uint8_t, 8> hdr = {0x27u, 63u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};
    SpanByteSource src(hdr);
    std::vector<std::uint8_t> storage;
    Rar4BitInput inp(storage, src);

    PpmdModel model;
    const auto res = model.init(inp, std::size_t{4} << 20u); // 4 MiB limit < 64 MiB requested
    CHECK(!res.has_value());
    CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
    CHECK(model.memory_limit_exceeded());
    CHECK(!model.is_initialized());
    CHECK_EQ(model.memory_bytes(), 0u);
    model.clear();
    CHECK(!model.memory_limit_exceeded());
}

TEST_CASE("rar4_ppmd_synthetic_edge_cases") {
    auto init_bytes = [](PpmdModel& model, std::span<const std::uint8_t> data, std::size_t max_mem) {
        SpanByteSource src(data);
        std::vector<std::uint8_t> storage;
        Rar4BitInput inp(storage, src);
        return model.init(inp, max_mem);
    };

    // Uninitialized continuation (reset == 0) must fail with CorruptData.
    {
        const std::array<std::uint8_t, 8> data = {0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x00u, 0x00u, 0x00u};
        PpmdModel model;
        const auto res = init_bytes(model, data, PpmdModel::kMaxMemoryBytes);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);
        CHECK(!model.is_initialized());
        CHECK(!model.memory_limit_exceeded());
    }

    // order < 2 (flags = 0x20 -> order = 1) must fail with CorruptData.
    {
        const std::array<std::uint8_t, 8> data = {0x20u, 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x00u, 0x00u};
        PpmdModel model;
        const auto res = init_bytes(model, data, PpmdModel::kMaxMemoryBytes);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);
        CHECK(!model.memory_limit_exceeded());
    }

    // order == 64 (flags = 0x3F) is the maximum valid order.
    {
        const std::array<std::uint8_t, 8> data = {0x3Fu, 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x00u, 0x00u};
        PpmdModel model;
        const auto res = init_bytes(model, data, std::size_t{2} << 20u);
        CHECK(res.has_value());
        CHECK(model.is_initialized());
        CHECK(!model.memory_limit_exceeded());
    }

    // flags & 0x40 sets a custom escape character byte.
    {
        const std::array<std::uint8_t, 9> data = {0x63u, 0x00u, 0x07u, 0x01u, 0x02u, 0x03u, 0x04u, 0x00u, 0x00u};
        PpmdModel model;
        const auto res = init_bytes(model, data, std::size_t{2} << 20u);
        CHECK(res.has_value());
        CHECK_EQ(*res, std::uint8_t{0x07u});
        CHECK_EQ(model.escape_char(), std::uint8_t{0x07u});
        CHECK(model.is_initialized());
    }

    // code_ == 0xFFFFFFFF must be rejected as CorruptData.
    {
        const std::array<std::uint8_t, 8> data = {0x23u, 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u};
        PpmdModel model;
        const auto res = init_bytes(model, data, std::size_t{2} << 20u);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);
        CHECK(!model.memory_limit_exceeded());
    }

    // 256 MiB boundary (max_mb = 255) rejected cleanly by smaller cap.
    {
        const std::array<std::uint8_t, 8> data = {0x23u, 0xFFu, 0x01u, 0x02u, 0x03u, 0x04u, 0x00u, 0x00u};
        PpmdModel model;
        const auto res = init_bytes(model, data, std::size_t{128} << 20u);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
        CHECK(model.memory_limit_exceeded());
    }

    // Synthetic random fuzz inputs must terminate cleanly without UB or crashes.
    {
        std::uint32_t rng = 0xCAFEBABEu;
        auto next_byte = [&rng]() noexcept -> std::uint8_t {
            rng = rng * 1664525u + 1013904223u;
            return static_cast<std::uint8_t>(rng >> 24u);
        };
        for (std::size_t trial = 0; trial < 32u; ++trial) {
            std::vector<std::uint8_t> buf(256u, 0u);
            buf[0] = static_cast<std::uint8_t>(0x20u | (next_byte() & 0x5Fu)); // reset + optional esc
            buf[1] = 0x00u; // 1 MiB arena so fuzz stays fast
            for (std::size_t i = 2u; i < buf.size(); ++i) {
                buf[i] = next_byte();
            }
            SpanByteSource src(buf);
            std::vector<std::uint8_t> storage;
            Rar4BitInput inp(storage, src);
            PpmdModel model;
            if (auto r = model.init(inp, std::size_t{2} << 20u); r) {
                for (std::size_t step = 0; step < 512u; ++step) {
                    if (!model.decode_byte(inp)) {
                        break;
                    }
                }
            }
        }
    }
}

TEST_CASE("rar4_header_crc16_ext_time_arctime_with_nested_comment") {
    // R-17: EXT_TIME with mtime (0 extra) and arctime (4-byte DOS time + 1 extra byte) = 7 bytes.
    const std::uint32_t dos_time =
        (44u << 25u) | (2u << 21u) | (29u << 16u) | (12u << 11u) | (34u << 5u) | 28u;
    const std::array<std::uint8_t, 4> name = {'a', '.', 't', 'x'};
    const std::array<std::uint8_t, 7> ext_time = {
        0x09u, 0x80u,             // flags: mtime present (0x8000) | arctime present + 1 extra byte (0x0009)
        0x12u, 0x34u, 0x56u, 0x78u, // arctime base DOS timestamp (4 bytes)
        0xAAu,                    // arctime 1 extra byte
    };

    std::vector<std::uint8_t> comment(13u, 0u);
    comment[2] = kBlockOldComment;
    write_le16_u8(comment.data() + 3, 0u);
    write_le16_u8(comment.data() + 5, 13u);
    stamp_header_crc16(comment);

    const std::size_t crc_end = 32u + name.size() + ext_time.size();
    std::vector<std::uint8_t> hdr(crc_end + comment.size(), 0u);
    hdr[2] = kBlockFile;
    write_le16_u8(hdr.data() + 3, static_cast<std::uint16_t>(kFileFlagExtTime | kFileFlagComment));
    write_le16_u8(hdr.data() + 5, static_cast<std::uint16_t>(hdr.size()));
    write_le32_u8(hdr.data() + 7, 16u);
    write_le32_u8(hdr.data() + 11, 32u);
    hdr[15] = kHostOsUnix;
    write_le32_u8(hdr.data() + 16, 0x12345678u);
    write_le32_u8(hdr.data() + 20, dos_time);
    hdr[24] = 29u;
    hdr[25] = 0x30u;
    write_le16_u8(hdr.data() + 26, static_cast<std::uint16_t>(name.size()));
    write_le32_u8(hdr.data() + 28, 0x000081A4u);
    std::memcpy(hdr.data() + 32u, name.data(), name.size());
    std::memcpy(hdr.data() + 32u + name.size(), ext_time.data(), ext_time.size());
    std::memcpy(hdr.data() + crc_end, comment.data(), comment.size());

    // Stamp CRC16 only over [2, crc_end), excluding nested legacy comment block.
    const std::uint32_t crc = crc32_bytes(std::span<const std::uint8_t>(hdr.data() + 2u, crc_end - 2u));
    write_le16_u8(hdr.data(), static_cast<std::uint16_t>(crc & 0xFFFFu));

    CHECK(verify_block_crc16(hdr));

    // Mutating an arctime byte must invalidate CRC16.
    hdr[32u + name.size() + 4u] ^= 0x01u;
    CHECK(!verify_block_crc16(hdr));
}

TEST_CASE("rar4_decode_limits_and_cancellation") {
    const auto dir = rar4_data_dir();
    if (!std::filesystem::exists(dir / "lz.rar")) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }

    // max_ppmd_memory_bytes cap rejects ppmd.rar before allocating arena
    {
        OpenOptions opts;
        opts.limits.max_ppmd_memory_bytes = 64u * 1024u;
        auto arch = Archive::open(dir / "ppmd.rar", opts);
        if (arch) {
            const auto res = arch->test_all();
            CHECK(!res.has_value());
            CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
        } else {
            CHECK_EQ(arch.error().code, ErrorCode::LimitExceeded);
        }
    }

    // max_dictionary_bytes cap rejects lz.rar
    {
        OpenOptions opts;
        opts.limits.max_dictionary_bytes = 1024u;
        auto arch = Archive::open(dir / "lz.rar", opts);
        if (arch) {
            const auto res = arch->test_all();
            CHECK(!res.has_value());
            CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
        } else {
            CHECK_EQ(arch.error().code, ErrorCode::LimitExceeded);
        }
    }

    // max_entry_unpacked_bytes cap rejects oversized entry
    {
        OpenOptions opts;
        opts.limits.max_entry_unpacked_bytes = 4u;
        auto arch = Archive::open(dir / "lz.rar", opts);
        if (arch) {
            const auto res = arch->test_all();
            CHECK(!res.has_value());
            CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
        } else {
            CHECK_EQ(arch.error().code, ErrorCode::LimitExceeded);
        }
    }

    // max_total_unpacked_bytes cap rejects archive extraction
    {
        OpenOptions opts;
        opts.limits.max_total_unpacked_bytes = 8u;
        auto arch = Archive::open(dir / "lz.rar", opts);
        if (arch) {
            const auto res = arch->test_all();
            CHECK(!res.has_value());
            CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
        } else {
            CHECK_EQ(arch.error().code, ErrorCode::LimitExceeded);
        }
    }

    // Cooperative cancel_flag on open and extract
    {
        std::atomic<bool> cancel{true};
        OpenOptions open_opts;
        open_opts.cancel_flag = &cancel;
        auto cancelled_open = Archive::open(dir / "lz.rar", open_opts);
        CHECK(!cancelled_open.has_value());
        CHECK_EQ(cancelled_open.error().code, ErrorCode::Cancelled);

        auto arch = Archive::open(dir / "lz.rar");
        CHECK(arch.has_value());
        ExtractOptions ex_opts;
        ex_opts.cancel_flag = &cancel;
        const auto cancelled_ex = arch->test_all(ex_opts);
        CHECK(!cancelled_ex.has_value());
        CHECK_EQ(cancelled_ex.error().code, ErrorCode::Cancelled);
    }
}

TEST_CASE("rar4_mutation_and_truncation_fuzz_300_plus") {
    const auto dir = rar4_data_dir();
    if (!std::filesystem::exists(dir / "lz.rar")) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }

    struct Corpus {
        const char* name;
        const char* password;
    };
    const std::array<Corpus, 10> corpus = {{
        {"lz.rar", nullptr},
        {"lz-solid.rar", nullptr},
        {"ppmd.rar", nullptr},
        {"ppmd-solid.rar", nullptr},
        {"filters.rar", nullptr},
        {"v20.rar", nullptr},
        {"v20-solid.rar", nullptr},
        {"v15.rar", nullptr},
        {"enc.rar", "parola \xE2\x9C\x93 123"},
        {"enc-headers.rar", "ba\xC5\x9Fl\xC4\xB1k \xC5\x9Fifresi"},
    }};

    std::size_t total_cases = 0;
    std::uint32_t rng = 0x13579BDFu;
    auto next_rng = [&rng]() noexcept -> std::uint32_t {
        rng = rng * 1664525u + 1013904223u;
        return rng;
    };

    for (const auto& item : corpus) {
        const auto orig = unrarun::test::read_file_bytes(dir / item.name);
        CHECK(orig.size() > 32u);

        OpenOptions opts;
        if (item.password != nullptr) {
            opts.password = std::string(item.password);
        }
        opts.limits.max_dictionary_bytes = std::uint64_t{16} << 20u;
        opts.limits.max_entry_unpacked_bytes = std::uint64_t{16} << 20u;
        opts.limits.max_total_unpacked_bytes = std::uint64_t{16} << 20u;
        opts.limits.max_ppmd_memory_bytes = std::size_t{16} << 20u;
        opts.limits.max_entries = 1024u;
        opts.limits.max_queued_filters = 1024u;

        // 24 single-bit / multi-bit flips (half in header prefix, half anywhere)
        const std::size_t flip_count = (item.password != nullptr) ? 16u : 28u;
        for (std::size_t k = 0; k < flip_count; ++k) {
            std::vector<std::byte> mutated = orig;
            const std::uint32_t r = next_rng();
            const std::size_t region = (k % 2u == 0u) ? std::min<std::size_t>(128u, mutated.size()) : mutated.size();
            const std::size_t pos = static_cast<std::size_t>(r >> 8u) % region;
            mutated[pos] ^= static_cast<std::byte>(1u << (r & 7u));
            if (k >= 16u) {
                const std::uint32_t r2 = next_rng();
                const std::size_t pos2 = static_cast<std::size_t>(r2 >> 8u) % mutated.size();
                mutated[pos2] ^= static_cast<std::byte>(0xFFu);
            }

            auto stream = std::make_shared<MemoryStream>(mutated);
            if (auto arch = Archive::open(stream, opts)) {
                (void)arch->test_all();
            }
            ++total_cases;
        }

        // 10 deterministic truncations
        const std::array<std::size_t, 10> cuts = {
            0u, 3u, 7u, 10u, 24u, 48u, 100u,
            orig.size() / 3u, orig.size() / 2u, orig.size() - 16u,
        };
        for (std::size_t cut : cuts) {
            const std::size_t len = std::min(cut, orig.size());
            std::vector<std::byte> truncated(orig.begin(), orig.begin() + static_cast<std::ptrdiff_t>(len));
            auto stream = std::make_shared<MemoryStream>(truncated);
            if (auto arch = Archive::open(stream, opts)) {
                (void)arch->test_all();
            }
            ++total_cases;
        }
    }

    CHECK(total_cases >= 300u);
}

TEST_CASE("rar4_legacy_v15_and_v20_encrypted_end_to_end") {
    const std::string_view pw = "password";
    const std::span<const std::uint8_t> pw_u8(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size());

    auto check_legacy = [&](std::uint8_t unpack_version,
                            std::span<const std::uint8_t> plain,
                            std::span<const std::uint8_t> cipher) {
        const auto bytes = make_legacy_encrypted_stored_rar(unpack_version, "secret.txt", plain, cipher);
        auto stream = std::make_shared<MemoryStream>(bytes);

        // Missing password
        {
            auto arch = Archive::open(stream);
            CHECK(arch.has_value());
            CHECK_EQ(arch->format(), ArchiveFormat::Rar4);
            CHECK(arch->needs_password());
            const auto vp = arch->verify_password();
            CHECK(!vp.has_value());
            CHECK_EQ(vp.error().code, ErrorCode::PasswordRequired);
            const auto re = arch->read_entry(0u);
            CHECK(!re.has_value());
            CHECK_EQ(re.error().code, ErrorCode::PasswordRequired);
        }

        // Wrong password
        {
            OpenOptions opts;
            opts.password = "wrong";
            auto arch = Archive::open(stream, opts);
            CHECK(arch.has_value());
            const auto vp = arch->verify_password();
            CHECK(!vp.has_value());
            CHECK_EQ(vp.error().code, ErrorCode::WrongPassword);
            const auto re = arch->read_entry(0u);
            CHECK(!re.has_value());
            CHECK_EQ(re.error().code, ErrorCode::WrongPassword);
        }

        // Correct password
        {
            OpenOptions opts;
            opts.password = std::string(pw);
            auto arch = Archive::open(stream, opts);
            CHECK(arch.has_value());
            CHECK(arch->verify_password().has_value());
            const auto re = arch->read_entry(0u);
            CHECK(re.has_value());
            CHECK_EQ(re->size(), plain.size());
            CHECK(std::equal(
                plain.begin(), plain.end(),
                reinterpret_cast<const std::uint8_t*>(re->data())));
        }
    };

    // RAR 1.5 encrypted stored member (XOR stream cipher is self-inverse)
    {
        const std::string_view pt_sv = "hello world";
        std::vector<std::uint8_t> pt(pt_sv.size());
        std::memcpy(pt.data(), pt_sv.data(), pt_sv.size());
        auto ct = pt;
        Rar15Decryptor enc(pw_u8);
        enc.decrypt_inplace(ct);
        check_legacy(15u, pt, ct);
    }

    // RAR 2.0 encrypted stored member (known vector from rar-rs crypto/rar20.rs)
    {
        const std::string_view pt_sv = "0123456789abcdefRAR2.0 block pad";
        std::vector<std::uint8_t> pt(pt_sv.size());
        std::memcpy(pt.data(), pt_sv.data(), pt_sv.size());
        const auto ct = from_hex_u8(
            "b714545a558bcaf7bc1838171d9e31ab"
            "814072fe027676654aa53f4bb30cad07");
        check_legacy(20u, pt, ct);
    }
}

namespace {

std::vector<std::uint8_t> build_custom_vm_lz_stream(bool valid_xor) {
    MsbBitWriter bw;
    bw.write(0u, 1u); // LZ block
    bw.write(0u, 1u); // keep = false

    // ll[20]: ll[1] = 1, ll[19] = 1, all others 0
    bw.write(0u, 4u);  // ll[0] = 0
    bw.write(1u, 4u);  // ll[1] = 1
    bw.write(15u, 4u); // zero run escape
    bw.write(15u, 4u); // skip 17 zeros (indices 2..18)
    bw.write(1u, 4u);  // ll[19] = 1

    // Huffman lh: sym 1 -> 0, sym 19 (11 + bits(7) zeros) -> 1
    // Emit main_[257] = 1 (all other 403 entries = 0)
    bw.write(1u, 1u); bw.write(117u, 7u); // 128 zeros (0..127)
    bw.write(1u, 1u); bw.write(118u, 7u); // 129 zeros (128..256)
    bw.write(0u, 1u);                     // main_[257] = 1
    bw.write(1u, 1u); bw.write(62u, 7u);  // 73 zeros
    bw.write(1u, 1u); bw.write(62u, 7u);  // 73 zeros (total 404)

    // Emit VM filter symbol 257 (code 0 in single-symbol main_ table)
    bw.write(0u, 1u);

    if (valid_xor) {
        // 7-byte VmBits payload: 0x06 signals extended 8-bit length (0 + 7 = 7 bytes)
        bw.write(0xA6u, 8u);
        bw.write(0x00u, 8u);
        bw.write(0u, 2u); bw.write(0u, 4u); // program index = 0 (new)
        bw.write(0u, 2u); bw.write(0u, 4u); // rel_start = 0
        bw.write(0u, 2u); bw.write(4u, 4u); // block size = 4
        bw.write(0u, 2u); bw.write(4u, 4u); // code length = 4 (XOR == 0)
        bw.write(0xDEu, 8u);
        bw.write(0xADu, 8u);
        bw.write(0xBEu, 8u);
        bw.write(0xCDu, 8u);
    } else {
        // 6-byte VmBits payload: XOR(0xDE, 0xAD, 0xBE) == 0xCD != 0
        bw.write(0xA5u, 8u);
        bw.write(0u, 2u); bw.write(0u, 4u); // program index = 0 (new)
        bw.write(0u, 2u); bw.write(0u, 4u); // rel_start = 0
        bw.write(0u, 2u); bw.write(4u, 4u); // block size = 4
        bw.write(0u, 2u); bw.write(3u, 4u); // code length = 3 (XOR != 0)
        bw.write(0xDEu, 8u);
        bw.write(0xADu, 8u);
        bw.write(0xBEu, 8u);
    }
    return bw.finish();
}

std::vector<std::uint8_t> build_ppmd_block(std::uint8_t flags, std::uint8_t max_mb) {
    return {flags, max_mb, 0x01u, 0x02u, 0x03u, 0x04u, 0x00u, 0x00u};
}

void append_rar4_file_block(
    std::vector<std::uint8_t>& arch,
    std::uint16_t flags,
    std::uint8_t unpack_version,
    std::uint8_t method_byte,
    std::string_view name,
    std::uint64_t unpacked_size,
    std::uint32_t file_crc,
    std::span<const std::uint8_t> payload,
    std::span<const std::uint8_t> salt = {}) {
    std::vector<std::uint8_t> hdr(32u + name.size() + salt.size(), 0u);
    hdr[2] = kBlockFile;
    write_le16_u8(hdr.data() + 3, flags);
    write_le16_u8(hdr.data() + 5, static_cast<std::uint16_t>(hdr.size()));
    write_le32_u8(hdr.data() + 7, static_cast<std::uint32_t>(payload.size()));
    write_le32_u8(hdr.data() + 11, static_cast<std::uint32_t>(unpacked_size));
    hdr[15] = kHostOsUnix;
    write_le32_u8(hdr.data() + 16, file_crc);
    write_le32_u8(hdr.data() + 20, 0u);
    hdr[24] = unpack_version;
    hdr[25] = method_byte;
    write_le16_u8(hdr.data() + 26, static_cast<std::uint16_t>(name.size()));
    write_le32_u8(hdr.data() + 28, (flags & kFileFlagWindowMask) == kFileFlagWindowMask ? 0x000041EDu : 0x000081A4u);
    std::memcpy(hdr.data() + 32u, name.data(), name.size());
    if (!salt.empty()) {
        std::memcpy(hdr.data() + 32u + name.size(), salt.data(), salt.size());
    }
    stamp_header_crc16(hdr);
    arch.insert(arch.end(), hdr.begin(), hdr.end());
    arch.insert(arch.end(), payload.begin(), payload.end());
}

std::vector<std::uint8_t> pad_to_16(std::vector<std::uint8_t> data) {
    const std::size_t rem = data.size() % 16u;
    if (rem != 0u) {
        data.resize(data.size() + (16u - rem), 0u);
    }
    return data;
}

struct TestNullSink final : Sink {
    VoidResult write(std::span<const std::byte>) override { return {}; }
};

class XorTestCryptoBackend final : public CryptoBackend {
public:
    std::string_view name() const noexcept override { return "xor-test"; }

    std::uint32_t crc32_update(
        std::uint32_t current_crc,
        std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().crc32_update(current_crc, data);
    }

    std::array<std::uint8_t, 20> sha1(std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().sha1(data);
    }

    std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().sha256(data);
    }

    std::array<std::uint8_t, 32> hmac_sha256(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().hmac_sha256(key, data);
    }

    Rar4DerivedKeys derive_rar4_keys(
        std::span<const std::uint8_t> password_utf8,
        std::span<const std::uint8_t, 8> salt) const noexcept override {
        std::vector<std::uint8_t> buf(password_utf8.begin(), password_utf8.end());
        buf.insert(buf.end(), salt.begin(), salt.end());
        const auto digest = portable_crypto_backend().sha256(buf);
        Rar4DerivedKeys out;
        std::memcpy(out.aes_key.data(), digest.data(), 16u);
        std::memcpy(out.iv.data(), digest.data() + 16u, 16u);
        return out;
    }

    Result<Rar5DerivedKeys> derive_rar5_keys(
        std::span<const std::uint8_t> password,
        std::span<const std::uint8_t, 16> salt,
        std::uint8_t kdf_log,
        std::uint8_t max_kdf_log) const override {
        return portable_crypto_backend().derive_rar5_keys(password, salt, kdf_log, max_kdf_log);
    }

    void aes128_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 16> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        for (std::size_t i = 0; i < blocks_inout.size(); ++i) {
            blocks_inout[i] ^= static_cast<std::uint8_t>(key[i & 15u] ^ iv_inout[i & 15u]);
        }
    }

    void aes256_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 32> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        portable_crypto_backend().aes256_cbc_decrypt_inplace(key, iv_inout, blocks_inout);
    }
};

std::vector<std::byte> make_encrypted_v29_rar(
    const CryptoBackend& crypto,
    std::string_view password,
    std::span<const std::uint8_t> raw_payload,
    std::uint64_t unpacked_size,
    bool encrypt_headers = false) {
    const std::array<std::uint8_t, 8> salt = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    const std::span<const std::uint8_t> pw(
        reinterpret_cast<const std::uint8_t*>(password.data()), password.size());

    auto enc_payload = pad_to_16(std::vector<std::uint8_t>(raw_payload.begin(), raw_payload.end()));
    {
        auto keys = crypto.derive_rar4_keys(pw, salt);
        crypto.aes128_cbc_decrypt_inplace(keys.aes_key, keys.iv, enc_payload);
    }

    std::vector<std::uint8_t> arch;
    arch.insert(arch.end(), rar4::kRar4Signature.begin(), rar4::kRar4Signature.end());

    std::vector<std::uint8_t> main_hdr(13u, 0u);
    main_hdr[2] = kBlockMain;
    write_le16_u8(main_hdr.data() + 3, encrypt_headers ? kMainFlagPassword : 0u);
    write_le16_u8(main_hdr.data() + 5, 13u);
    stamp_header_crc16(main_hdr);
    arch.insert(arch.end(), main_hdr.begin(), main_hdr.end());

    std::vector<std::uint8_t> file_blk;
    append_rar4_file_block(
        file_blk,
        static_cast<std::uint16_t>(kFileFlagPassword | kFileFlagSalt),
        29u,
        0x33u,
        "f.bin",
        unpacked_size,
        0u,
        enc_payload,
        salt);

    if (encrypt_headers) {
        const std::size_t head_size = 32u + 5u + salt.size();
        auto enc_hdr = pad_to_16(std::vector<std::uint8_t>(file_blk.begin(), file_blk.begin() + static_cast<std::ptrdiff_t>(head_size)));
        auto keys = crypto.derive_rar4_keys(pw, salt);
        crypto.aes128_cbc_decrypt_inplace(keys.aes_key, keys.iv, enc_hdr);
        arch.insert(arch.end(), salt.begin(), salt.end());
        arch.insert(arch.end(), enc_hdr.begin(), enc_hdr.end());
        arch.insert(arch.end(), enc_payload.begin(), enc_payload.end());

        std::vector<std::uint8_t> end_hdr(7u, 0u);
        end_hdr[2] = kBlockEnd;
        write_le16_u8(end_hdr.data() + 5, 7u);
        stamp_header_crc16(end_hdr);
        end_hdr = pad_to_16(std::move(end_hdr));
        auto ekeys = crypto.derive_rar4_keys(pw, salt);
        crypto.aes128_cbc_decrypt_inplace(ekeys.aes_key, ekeys.iv, end_hdr);
        arch.insert(arch.end(), salt.begin(), salt.end());
        arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());
    } else {
        arch.insert(arch.end(), file_blk.begin(), file_blk.end());
        std::vector<std::uint8_t> end_hdr(7u, 0u);
        end_hdr[2] = kBlockEnd;
        write_le16_u8(end_hdr.data() + 5, 7u);
        stamp_header_crc16(end_hdr);
        arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());
    }

    std::vector<std::byte> out(arch.size());
    std::memcpy(out.data(), arch.data(), arch.size());
    return out;
}

} // namespace

TEST_CASE("rar4_unpack29_rejects_custom_vm_bytecode") {
    DecodeLimits limits;
    // Valid XOR == 0 custom bytecode returns UnsupportedFeature.
    {
        const auto packed = build_custom_vm_lz_stream(true);
        SpanByteSource src(packed);
        Unpack29 dec;
        const auto res = dec.decode(
            src,
            4u,
            false,
            limits,
            nullptr,
            [](std::span<const std::uint8_t>) -> VoidResult { return {}; });
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::UnsupportedFeature);
    }
    // Invalid XOR != 0 bytecode returns CorruptData.
    {
        const auto packed = build_custom_vm_lz_stream(false);
        SpanByteSource src(packed);
        Unpack29 dec;
        const auto res = dec.decode(
            src,
            4u,
            false,
            limits,
            nullptr,
            [](std::span<const std::uint8_t>) -> VoidResult { return {}; });
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::CorruptData);
    }
}

TEST_CASE("rar4_encrypted_error_mapping_preserves_unsupported_and_limits") {
    XorTestCryptoBackend crypto;
    const std::string_view pw = "secret";
    const auto vm_valid_xor = build_custom_vm_lz_stream(true);
    const auto vm_bad_xor = build_custom_vm_lz_stream(false);

    // Custom RarVM bytecode (XOR == 0) with valid key returns UnsupportedFeature (not WrongPassword).
    {
        const auto bytes = make_encrypted_v29_rar(crypto, pw, vm_valid_xor, 4u);
        OpenOptions opts;
        opts.password = std::string(pw);
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, ExtractOptions{});
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::UnsupportedFeature);
    }

    // Wrong password still maps to WrongPassword.
    {
        const auto bytes = make_encrypted_v29_rar(crypto, pw, vm_valid_xor, 4u);
        OpenOptions opts;
        opts.password = "wrong";
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, ExtractOptions{});
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::WrongPassword);
    }

    // Invalid bytecode XOR checksum with encrypted entry maps CorruptData -> WrongPassword.
    {
        const auto bytes = make_encrypted_v29_rar(crypto, pw, vm_bad_xor, 4u);
        OpenOptions opts;
        opts.password = std::string(pw);
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, ExtractOptions{});
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::WrongPassword);
    }

    // Explicit max_filter_block_bytes cap returns LimitExceeded (never WrongPassword).
    {
        const auto bytes = make_encrypted_v29_rar(crypto, pw, vm_valid_xor, 4u);
        OpenOptions opts;
        opts.password = std::string(pw);
        opts.limits.max_filter_block_bytes = 2u;
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, ExtractOptions{});
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::LimitExceeded);
    }

    // Explicit low max_ppmd_memory_bytes returns LimitExceeded (never WrongPassword).
    {
        const auto ppmd_2mb = build_ppmd_block(0xA3u, 1u); // PPMd + reset, order=4, 2 MiB
        const auto bytes = make_encrypted_v29_rar(crypto, pw, ppmd_2mb, 4u);
        OpenOptions opts;
        opts.password = std::string(pw);
        opts.limits.max_ppmd_memory_bytes = 64u * 1024u;
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, ExtractOptions{});
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::LimitExceeded);
    }

    // Encrypted headers (-hp): PPMd memory limit returns LimitExceeded (never WrongPassword).
    {
        const auto ppmd_129mb = build_ppmd_block(0xA3u, 128u); // PPMd + reset, order=4, 129 MiB
        const auto bytes = make_encrypted_v29_rar(crypto, pw, ppmd_129mb, 4u, true);
        OpenOptions opts;
        opts.password = std::string(pw);
        opts.limits.max_ppmd_memory_bytes = std::size_t{128} << 20u;
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, ExtractOptions{});
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::LimitExceeded);
    }

    // REQ-6: Non-hp encrypted entry hitting default 128 MiB PPMd cap preserves LimitExceeded.
    {
        const auto ppmd_129mb = build_ppmd_block(0xA3u, 128u); // PPMd + reset, order=4, 129 MiB
        const auto bytes = make_encrypted_v29_rar(crypto, pw, ppmd_129mb, 4u, false);
        OpenOptions opts;
        opts.password = std::string(pw);
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, ExtractOptions{});
        CHECK(!ex.has_value());
        CHECK_EQ(ex.error().code, ErrorCode::LimitExceeded);
    }
}

TEST_CASE("rar4_solid_chain_survives_intervening_non_solid_directory") {
    // Entry 0: a.bin (Unpack29 LZ, solid=false) -> "ABCA", ends block with new_block=true.
    std::vector<std::uint8_t> packed_a;
    {
        MsbBitWriter bw;
        bw.write(0u, 1u); // LZ block
        bw.write(0u, 1u); // keep = false
        // ll[20]: ll[2] = 1, ll[19] = 1
        bw.write(0u, 4u);
        bw.write(0u, 4u);
        bw.write(1u, 4u);
        bw.write(15u, 4u);
        bw.write(14u, 4u); // skip 16 zeros (3..18)
        bw.write(1u, 4u);
        // main_[65]='A', [66]='B', [67]='C', [256]=EOB -> length 2 each
        bw.write(1u, 1u); bw.write(54u, 7u);  // 65 zeros (0..64)
        bw.write(0u, 1u);                     // 'A' (65) -> 00
        bw.write(0u, 1u);                     // 'B' (66) -> 01
        bw.write(0u, 1u);                     // 'C' (67) -> 10
        bw.write(1u, 1u); bw.write(117u, 7u); // 128 zeros (68..195)
        bw.write(1u, 1u); bw.write(49u, 7u);  // 60 zeros (196..255)
        bw.write(0u, 1u);                     // EOB (256) -> 11
        bw.write(1u, 1u); bw.write(117u, 7u); // 128 zeros (257..384)
        bw.write(1u, 1u); bw.write(8u, 7u);   // 19 zeros (385..403)
        // Emit "ABCA" then EOB (11) + new_block=true (1)
        bw.write(0u, 2u); // 'A'
        bw.write(1u, 2u); // 'B'
        bw.write(2u, 2u); // 'C'
        bw.write(0u, 2u); // 'A'
        bw.write(3u, 2u); // EOB (256)
        bw.write(1u, 1u); // start new block next entry
        packed_a = bw.finish();
    }

    // Entry 2: b.bin (Unpack29 LZ, solid=true) -> copies "ABCA" from Entry 0 via dist=4, len=2 twice.
    std::vector<std::uint8_t> packed_b;
    {
        MsbBitWriter bw;
        bw.write(0u, 1u); // LZ block
        bw.write(0u, 1u); // keep = false
        // ll[20]: ll[1] = 1, ll[19] = 1
        bw.write(0u, 4u);
        bw.write(1u, 4u);
        bw.write(15u, 4u);
        bw.write(15u, 4u); // skip 17 zeros (2..18)
        bw.write(1u, 4u);
        // main_[263] = 1 (short match: dist = 1 + bits(2), len = 2)
        bw.write(1u, 1u); bw.write(117u, 7u); // 128 zeros (0..127)
        bw.write(1u, 1u); bw.write(113u, 7u); // 124 zeros (128..251)
        bw.write(1u, 1u); bw.write(0u, 7u);   // 11 zeros (252..262)
        bw.write(0u, 1u);                     // sym 263 -> 0
        bw.write(1u, 1u); bw.write(117u, 7u); // 128 zeros (264..391)
        bw.write(1u, 1u); bw.write(1u, 7u);   // 12 zeros (392..403)
        // Two matches at dist=4 (1 + 3), len=2 -> "AB" + "CA"
        bw.write(0u, 1u); bw.write(3u, 2u);
        bw.write(0u, 1u); bw.write(3u, 2u);
        packed_b = bw.finish();
    }

    const std::array<std::uint8_t, 4> expected = {'A', 'B', 'C', 'A'};
    const std::uint32_t expected_crc = crc32_bytes(expected);

    std::vector<std::uint8_t> arch;
    arch.insert(arch.end(), rar4::kRar4Signature.begin(), rar4::kRar4Signature.end());
    std::vector<std::uint8_t> main_hdr(13u, 0u);
    main_hdr[2] = kBlockMain;
    write_le16_u8(main_hdr.data() + 3, kMainFlagSolid);
    write_le16_u8(main_hdr.data() + 5, 13u);
    stamp_header_crc16(main_hdr);
    arch.insert(arch.end(), main_hdr.begin(), main_hdr.end());

    append_rar4_file_block(arch, 0u, 29u, 0x33u, "a.bin", 4u, expected_crc, packed_a);
    append_rar4_file_block(arch, kFileFlagWindowMask, 29u, 0x30u, "mid", 0u, 0u, {});
    append_rar4_file_block(arch, kFileFlagSolid, 29u, 0x33u, "b.bin", 4u, expected_crc, packed_b);

    std::vector<std::uint8_t> end_hdr(7u, 0u);
    end_hdr[2] = kBlockEnd;
    write_le16_u8(end_hdr.data() + 5, 7u);
    stamp_header_crc16(end_hdr);
    arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());

    std::vector<std::byte> bytes(arch.size());
    std::memcpy(bytes.data(), arch.data(), arch.size());
    auto arch_res = Archive::open(std::make_shared<MemoryStream>(bytes));
    CHECK(arch_res.has_value());
    CHECK_EQ(arch_res->entries().size(), 3u);

    // read_entry(2) exercises solid_chain_start().
    const auto b_data = arch_res->read_entry(2u);
    CHECK(b_data.has_value());
    CHECK_EQ(b_data->size(), 4u);
    CHECK(std::equal(expected.begin(), expected.end(), reinterpret_cast<const std::uint8_t*>(b_data->data())));

    // test_all(threads=1) exercises extract_stream().
    ExtractOptions ex1;
    ex1.threads = 1u;
    CHECK(arch_res->test_all(ex1).has_value());

    // test_all(threads=4) exercises extract_parallel().
    ExtractOptions ex4;
    ex4.threads = 4u;
    CHECK(arch_res->test_all(ex4).has_value());
}

void write_rar4_file(const std::filesystem::path& path, std::span<const std::byte> data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    CHECK(static_cast<bool>(ofs));
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    CHECK(static_cast<bool>(ofs));
}

std::vector<std::byte> make_rar4_volume_part(
    bool is_first,
    bool has_next,
    std::uint16_t file_flags,
    std::uint8_t unpack_version,
    std::uint8_t method_byte,
    std::string_view name,
    std::uint64_t unpacked_size,
    std::uint32_t file_crc,
    std::span<const std::uint8_t> payload,
    std::span<const std::uint8_t> salt = {}) {
    std::vector<std::uint8_t> arch;
    arch.insert(arch.end(), rar4::kRar4Signature.begin(), rar4::kRar4Signature.end());

    std::vector<std::uint8_t> main_hdr(13u, 0u);
    main_hdr[2] = kBlockMain;
    const std::uint16_t mflags = static_cast<std::uint16_t>(
        kMainFlagVolume | kMainFlagNewNumbering | (is_first ? kMainFlagFirstVolume : 0u));
    write_le16_u8(main_hdr.data() + 3, mflags);
    write_le16_u8(main_hdr.data() + 5, 13u);
    stamp_header_crc16(main_hdr);
    arch.insert(arch.end(), main_hdr.begin(), main_hdr.end());

    append_rar4_file_block(arch, file_flags, unpack_version, method_byte, name, unpacked_size, file_crc, payload, salt);

    std::vector<std::uint8_t> end_hdr(7u, 0u);
    end_hdr[2] = kBlockEnd;
    write_le16_u8(end_hdr.data() + 3, has_next ? kEndFlagNextVolume : std::uint16_t{0u});
    write_le16_u8(end_hdr.data() + 5, 7u);
    stamp_header_crc16(end_hdr);
    arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());

    std::vector<std::byte> out(arch.size());
    std::memcpy(out.data(), arch.data(), arch.size());
    return out;
}

TEST_CASE("rar4_verify_password_skips_zero_byte_and_enforces_total_budget") {
    XorTestCryptoBackend crypto;
    const std::string_view pw = "secret";
    const std::span<const std::uint8_t> pw_u8(
        reinterpret_cast<const std::uint8_t*>(pw.data()), pw.size());
    const std::array<std::uint8_t, 8> salt1 = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    const std::array<std::uint8_t, 8> salt2 = {9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u};

    auto xor_encrypt_16 = [&](std::span<const std::uint8_t> plain,
                              std::span<const std::uint8_t, 8> salt) {
        auto buf = pad_to_16(std::vector<std::uint8_t>(plain.begin(), plain.end()));
        auto keys = crypto.derive_rar4_keys(pw_u8, salt);
        crypto.aes128_cbc_decrypt_inplace(keys.aes_key, keys.iv, buf);
        return buf;
    };

    // REQ-4: 0-byte encrypted entry with packed_size > 0 followed by non-empty encrypted entry.
    // Wrong password must NOT falsely pass on the 0-byte entry.
    {
        const std::array<std::uint8_t, 4> plain = {'A', 'B', 'C', 'D'};
        const std::uint32_t plain_crc = crc32_bytes(plain);
        const std::vector<std::uint8_t> empty_ct(16u, 0xEEu);
        const auto real_ct = xor_encrypt_16(plain, salt2);

        std::vector<std::uint8_t> arch;
        arch.insert(arch.end(), rar4::kRar4Signature.begin(), rar4::kRar4Signature.end());
        std::vector<std::uint8_t> main_hdr(13u, 0u);
        main_hdr[2] = kBlockMain;
        write_le16_u8(main_hdr.data() + 5, 13u);
        stamp_header_crc16(main_hdr);
        arch.insert(arch.end(), main_hdr.begin(), main_hdr.end());

        const auto enc_flags = static_cast<std::uint16_t>(kFileFlagPassword | kFileFlagSalt);
        append_rar4_file_block(arch, enc_flags, 29u, 0x33u, "empty.bin", 0u, 0u, empty_ct, salt1);
        append_rar4_file_block(arch, enc_flags, 29u, 0x30u, "real.bin", plain.size(), plain_crc, real_ct, salt2);

        std::vector<std::uint8_t> end_hdr(7u, 0u);
        end_hdr[2] = kBlockEnd;
        write_le16_u8(end_hdr.data() + 5, 7u);
        stamp_header_crc16(end_hdr);
        arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());

        std::vector<std::byte> bytes(arch.size());
        std::memcpy(bytes.data(), arch.data(), arch.size());
        auto stream = std::make_shared<MemoryStream>(bytes);

        OpenOptions wrong_opts;
        wrong_opts.password = "wrong";
        auto wrong_reader = Rar4Reader::open_stream(stream, 0u, wrong_opts, crypto);
        CHECK(wrong_reader.has_value());
        const auto wrong_vp = (*wrong_reader)->verify_password();
        CHECK(!wrong_vp.has_value());
        CHECK_EQ(wrong_vp.error().code, ErrorCode::WrongPassword);

        OpenOptions ok_opts;
        ok_opts.password = std::string(pw);
        auto ok_reader = Rar4Reader::open_stream(stream, 0u, ok_opts, crypto);
        CHECK(ok_reader.has_value());
        CHECK((*ok_reader)->verify_password().has_value());

        // Public Archive::verify_password(cancel_flag) honors pre-cancelled flag.
        auto pub_arch = Archive::open(stream, ok_opts);
        CHECK(pub_arch.has_value());
        std::atomic<bool> cancel{true};
        const auto cancelled = pub_arch->verify_password(&cancel);
        CHECK(!cancelled.has_value());
        CHECK_EQ(cancelled.error().code, ErrorCode::Cancelled);
        cancel.store(false, std::memory_order_relaxed);
        // Archive::open uses real AES-128-CBC (not XorTestCryptoBackend), so uncanceled probe runs and rejects ciphertext.
        const auto uncanceled = pub_arch->verify_password(&cancel);
        CHECK(!uncanceled.has_value());
        CHECK_EQ(uncanceled.error().code, ErrorCode::WrongPassword);
    }

    // REQ-5: Solid chain where a 1-byte encrypted entry sits behind a 64-byte encrypted lead entry.
    // verify_password() must enforce DecodeLimits::max_total_unpacked_bytes.
    {
        const std::vector<std::uint8_t> lead_plain(64u, 0x4Cu);
        const std::array<std::uint8_t, 1> tail_plain = {0x58u};
        const auto lead_ct = xor_encrypt_16(lead_plain, salt1);
        const auto tail_ct = xor_encrypt_16(tail_plain, salt2);

        std::vector<std::uint8_t> arch;
        arch.insert(arch.end(), rar4::kRar4Signature.begin(), rar4::kRar4Signature.end());
        std::vector<std::uint8_t> main_hdr(13u, 0u);
        main_hdr[2] = kBlockMain;
        write_le16_u8(main_hdr.data() + 3, kMainFlagSolid);
        write_le16_u8(main_hdr.data() + 5, 13u);
        stamp_header_crc16(main_hdr);
        arch.insert(arch.end(), main_hdr.begin(), main_hdr.end());

        const auto lead_flags = static_cast<std::uint16_t>(kFileFlagPassword | kFileFlagSalt);
        const auto tail_flags = static_cast<std::uint16_t>(kFileFlagPassword | kFileFlagSalt | kFileFlagSolid);
        append_rar4_file_block(
            arch, lead_flags, 29u, 0x30u, "lead.bin", lead_plain.size(), crc32_bytes(lead_plain), lead_ct, salt1);
        append_rar4_file_block(
            arch, tail_flags, 29u, 0x30u, "tail.bin", tail_plain.size(), crc32_bytes(tail_plain), tail_ct, salt2);

        std::vector<std::uint8_t> end_hdr(7u, 0u);
        end_hdr[2] = kBlockEnd;
        write_le16_u8(end_hdr.data() + 5, 7u);
        stamp_header_crc16(end_hdr);
        arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());

        std::vector<std::byte> bytes(arch.size());
        std::memcpy(bytes.data(), arch.data(), arch.size());
        auto stream = std::make_shared<MemoryStream>(bytes);

        OpenOptions tight_opts;
        tight_opts.password = std::string(pw);
        tight_opts.limits.max_total_unpacked_bytes = 32u;
        auto tight_reader = Rar4Reader::open_stream(stream, 0u, tight_opts, crypto);
        CHECK(tight_reader.has_value());
        const auto tight_vp = (*tight_reader)->verify_password();
        CHECK(!tight_vp.has_value());
        CHECK_EQ(tight_vp.error().code, ErrorCode::LimitExceeded);

        OpenOptions ok_opts;
        ok_opts.password = std::string(pw);
        ok_opts.limits.max_total_unpacked_bytes = 64u;
        auto ok_reader = Rar4Reader::open_stream(stream, 0u, ok_opts, crypto);
        CHECK(ok_reader.has_value());
        CHECK((*ok_reader)->verify_password().has_value());
    }
}

TEST_CASE("rar4_truncated_aes_tail_and_split_continuation_mismatch") {
    // REQ-8 RAR4 parity: truncated non-16-byte-aligned AES tail must error (never silently drop bytes).
    {
        XorTestCryptoBackend crypto;
        const std::string_view pw = "secret";
        const std::vector<std::uint8_t> unaligned_ct(20u, 0xAAu); // 16 + 4 trailing bytes
        std::vector<std::uint8_t> arch;
        arch.insert(arch.end(), rar4::kRar4Signature.begin(), rar4::kRar4Signature.end());
        std::vector<std::uint8_t> main_hdr(13u, 0u);
        main_hdr[2] = kBlockMain;
        write_le16_u8(main_hdr.data() + 5, 13u);
        stamp_header_crc16(main_hdr);
        arch.insert(arch.end(), main_hdr.begin(), main_hdr.end());
        const std::array<std::uint8_t, 8> salt1 = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
        append_rar4_file_block(
            arch,
            static_cast<std::uint16_t>(kFileFlagPassword | kFileFlagSalt),
            29u,
            0x30u,
            "tail.bin",
            16u,
            0u,
            unaligned_ct,
            salt1);
        std::vector<std::uint8_t> end_hdr(7u, 0u);
        end_hdr[2] = kBlockEnd;
        write_le16_u8(end_hdr.data() + 5, 7u);
        stamp_header_crc16(end_hdr);
        arch.insert(arch.end(), end_hdr.begin(), end_hdr.end());
        std::vector<std::byte> stored_bytes(arch.size());
        std::memcpy(stored_bytes.data(), arch.data(), arch.size());

        OpenOptions opts;
        opts.password = std::string(pw);
        auto reader = Rar4Reader::open_stream(std::make_shared<MemoryStream>(stored_bytes), 0u, opts, crypto);
        CHECK(reader.has_value());
        ExtractOptions no_crc;
        no_crc.verify_checksum = false;
        TestNullSink sink;
        const auto ex = (*reader)->extract_entry(0u, sink, no_crc);
        CHECK(!ex.has_value());
        CHECK(ex.error().code == ErrorCode::CorruptData || ex.error().code == ErrorCode::WrongPassword);
    }

    // REQ-8 RAR4 parity: RAR 2.0 encrypted stored entry with non-16-byte-aligned tail must error.
    {
        const std::vector<std::uint8_t> unaligned_ct(20u, 0xBBu);
        const std::vector<std::uint8_t> dummy_pt(16u, 0u);
        const auto v20_bytes = make_legacy_encrypted_stored_rar(20u, "tail20.bin", dummy_pt, unaligned_ct);
        OpenOptions opts;
        opts.password = "password";
        auto arch = Archive::open(std::make_shared<MemoryStream>(v20_bytes), opts);
        CHECK(arch.has_value());
        ExtractOptions no_crc;
        no_crc.verify_checksum = false;
        const auto out = arch->read_entry(0u, no_crc);
        CHECK(!out.has_value());
        CHECK(out.error().code == ErrorCode::CorruptData || out.error().code == ErrorCode::WrongPassword);
    }

    // REQ-8 RAR4 parity: multi-salt split AES entry with unaligned trailing bytes in part1 must error.
    {
        const std::array<std::uint8_t, 8> salt1 = {1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u};
        const std::array<std::uint8_t, 8> salt2 = {2u, 2u, 2u, 2u, 2u, 2u, 2u, 2u};
        const std::vector<std::uint8_t> part1_ct(20u, 0xCCu); // 16 + 4 trailing bytes
        const std::vector<std::uint8_t> part2_ct(16u, 0xDDu);
        const auto f1 = static_cast<std::uint16_t>(kFileFlagPassword | kFileFlagSalt | kFileFlagSplitAfter);
        const auto f2 = static_cast<std::uint16_t>(kFileFlagPassword | kFileFlagSalt | kFileFlagSplitBefore);

        unrarun::test::ScopedTempDir tmp("unrarun_rar4_multisalt_tail");
        const auto p1 = tmp.path() / "ms.part1.rar";
        const auto p2 = tmp.path() / "ms.part2.rar";
        write_rar4_file(p1, make_rar4_volume_part(true, true, f1, 29u, 0x30u, "ms.bin", 16u, 0u, part1_ct, salt1));
        write_rar4_file(p2, make_rar4_volume_part(false, false, f2, 29u, 0x30u, "ms.bin", 16u, 0u, part2_ct, salt2));

        OpenOptions opts;
        opts.password = "secret";
        auto arch = Archive::open(p1, opts);
        CHECK(arch.has_value());
        ExtractOptions no_crc;
        no_crc.verify_checksum = false;
        const auto out = arch->read_entry(0u, no_crc);
        CHECK(!out.has_value());
        CHECK(out.error().code == ErrorCode::CorruptData || out.error().code == ErrorCode::WrongPassword);
    }

    // REQ-9 RAR4 parity: split-file continuation with mismatched metadata -> CorruptHeader.
    {
        const std::array<std::uint8_t, 4> part1_data = {'A', 'B', 'C', 'D'};
        const std::array<std::uint8_t, 4> part2_data = {'E', 'F', 'G', 'H'};
        const std::array<std::uint8_t, 8> combined = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};
        const std::uint32_t combined_crc = crc32_bytes(combined);

        struct MismatchCase {
            std::uint16_t part2_flags;
            std::uint8_t part2_ver;
            std::uint8_t part2_method;
            std::uint64_t part2_unpacked;
        };
        const std::array<MismatchCase, 5> cases = {{
            {kFileFlagSplitBefore, 29u, 0x30u, 12u},                                      // unpacked_size
            {static_cast<std::uint16_t>(kFileFlagSplitBefore | kFileFlagSolid), 29u, 0x30u, 8u}, // is_solid
            {kFileFlagSplitBefore, 29u, 0x31u, 8u},                                       // method
            {kFileFlagSplitBefore, 20u, 0x30u, 8u},                                       // unpack_version
            {static_cast<std::uint16_t>(kFileFlagSplitBefore | 0x0020u), 29u, 0x30u, 8u}, // dictionary_size
        }};

        for (const auto& c : cases) {
            unrarun::test::ScopedTempDir tmp("unrarun_rar4_split_mismatch");
            const auto p1 = tmp.path() / "vol.part1.rar";
            const auto p2 = tmp.path() / "vol.part2.rar";
            write_rar4_file(
                p1,
                make_rar4_volume_part(true, true, kFileFlagSplitAfter, 29u, 0x30u, "split.bin", 8u, 0u, part1_data));
            write_rar4_file(
                p2,
                make_rar4_volume_part(
                    false, false, c.part2_flags, c.part2_ver, c.part2_method, "split.bin", c.part2_unpacked, combined_crc, part2_data));

            auto arch = Archive::open(p1);
            CHECK(!arch.has_value());
            CHECK_EQ(arch.error().code, ErrorCode::CorruptHeader);
        }

        // Baseline: matching split parts open cleanly and yield combined bytes.
        {
            unrarun::test::ScopedTempDir tmp("unrarun_rar4_split_ok");
            const auto p1 = tmp.path() / "vol.part1.rar";
            const auto p2 = tmp.path() / "vol.part2.rar";
            write_rar4_file(
                p1,
                make_rar4_volume_part(true, true, kFileFlagSplitAfter, 29u, 0x30u, "split.bin", 8u, 0u, part1_data));
            write_rar4_file(
                p2,
                make_rar4_volume_part(false, false, kFileFlagSplitBefore, 29u, 0x30u, "split.bin", 8u, combined_crc, part2_data));

            auto arch = Archive::open(p1);
            CHECK(arch.has_value());
            const auto out = arch->read_entry(0u);
            CHECK(out.has_value());
            CHECK_EQ(out->size(), combined.size());
            CHECK(std::equal(
                combined.begin(),
                combined.end(),
                reinterpret_cast<const std::uint8_t*>(out->data())));
        }
    }
}

UNRARUN_TEST_MAIN()

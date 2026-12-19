// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/endian.hpp"
#include "crypto/crc32.hpp"
#include "crypto/rar_legacy_crypto.hpp"
#include "format/rar4/bit_input.hpp"
#include "format/rar4/filters.hpp"
#include "format/rar4/headers.hpp"
#include "format/rar4/ppmd.hpp"
#include "format/rar4/unpack29.hpp"

#include <unrarun/unrarun.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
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
    arch.insert(arch.end(), kRar4Signature.begin(), kRar4Signature.end());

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
    CHECK(!model.is_initialized());
    CHECK_EQ(model.memory_bytes(), 0u);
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

TEST_CASE("rar4_unpack29_rejects_custom_vm_bytecode") {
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

    // read_vm_lz: first = 0x80 (new) | 0x20 (size present) | 0x05 (6 data bytes)
    bw.write(0xA5u, 8u);
    // 48-bit VmBits payload: encoded(0), encoded(0), encoded(4), encoded(3), 3 raw bytes
    bw.write(0u, 2u); bw.write(0u, 4u); // program index = 0 (new)
    bw.write(0u, 2u); bw.write(0u, 4u); // rel_start = 0
    bw.write(0u, 2u); bw.write(4u, 4u); // block size = 4
    bw.write(0u, 2u); bw.write(3u, 4u); // code length = 3
    bw.write(0xDEu, 8u);
    bw.write(0xADu, 8u);
    bw.write(0xBEu, 8u);

    const auto packed = bw.finish();
    SpanByteSource src(packed);
    DecodeLimits limits;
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

UNRARUN_TEST_MAIN()

// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar5/headers.hpp"

#include "core/endian.hpp"
#include "core/vint.hpp"
#include "crypto/secure_zero.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace unrarun::detail {

namespace {

constexpr std::uint64_t kWindowsEpochOffsetTicks = 116444736000000000ULL;

struct ZeroBytesOnExit {
    std::uint8_t* data = nullptr;
    std::size_t size = 0;
    ~ZeroBytesOnExit() {
        if (data != nullptr && size > 0) {
            secure_zero(data, size);
        }
    }
    ZeroBytesOnExit(std::uint8_t* ptr, std::size_t len) noexcept : data(ptr), size(len) {}
    ZeroBytesOnExit(const ZeroBytesOnExit&) = delete;
    ZeroBytesOnExit& operator=(const ZeroBytesOnExit&) = delete;
};

void filetime_to_unix(std::uint64_t ft, std::int64_t& secs, std::uint32_t& nanos) noexcept {
    if (ft >= kWindowsEpochOffsetTicks) {
        const std::uint64_t diff = ft - kWindowsEpochOffsetTicks;
        secs = static_cast<std::int64_t>(diff / 10000000ULL);
        nanos = static_cast<std::uint32_t>((diff % 10000000ULL) * 100ULL);
    } else {
        const std::uint64_t diff = kWindowsEpochOffsetTicks - ft;
        const std::uint64_t whole = (diff + 9999999ULL) / 10000000ULL;
        secs = -static_cast<std::int64_t>(whole);
        const std::uint64_t rem = whole * 10000000ULL - diff;
        nanos = static_cast<std::uint32_t>(rem * 100ULL);
    }
}

Result<Rar5RawBlock> parse_common_fields(std::vector<std::byte> body, std::uint64_t data_offset) {
    ByteCursor cur(body);
    auto type = cur.read_vint();
    if (!type) return std::unexpected(type.error());
    auto flags = cur.read_vint();
    if (!flags) return std::unexpected(flags.error());

    std::uint64_t extra_size = 0;
    if ((*flags & kRar5FlagExtraArea) != 0u) {
        auto es = cur.read_vint();
        if (!es) return std::unexpected(es.error());
        extra_size = *es;
    }

    std::uint64_t data_size = 0;
    if ((*flags & kRar5FlagDataArea) != 0u) {
        auto ds = cur.read_vint();
        if (!ds) return std::unexpected(ds.error());
        data_size = *ds;
    }

    if (extra_size > body.size() || cur.position() > body.size() - static_cast<std::size_t>(extra_size)) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 extra area size exceeds header body"));
    }

    Rar5RawBlock block;
    block.type = *type;
    block.flags = *flags;
    block.data_size = data_size;
    block.data_offset = data_offset;
    block.extra_offset = body.size() - static_cast<std::size_t>(extra_size);
    block.body_pos = cur.position();
    block.body = std::move(body);
    return block;
}

} // namespace

Result<std::optional<Rar5RawBlock>> read_rar5_block(
    SeekableStream& stream,
    const Rar5DerivedKeys* header_key,
    const CryptoBackend& crypto,
    std::size_t max_header_bytes) {
    if (header_key == nullptr) {
        std::array<std::byte, 4> crc_buf{};
        auto first = stream.read(std::span<std::byte>(crc_buf.data(), 1));
        if (!first) return std::unexpected(first.error());
        if (*first == 0) {
            return std::optional<Rar5RawBlock>{std::nullopt};
        }
        if (auto rest = stream.read_exact(std::span<std::byte>(crc_buf.data() + 1, 3)); !rest) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated RAR5 header CRC"));
        }
        const std::uint32_t stored_crc = read_le32(crc_buf.data());

        // RAR5 header size vint is at most 3 bytes (max 2 MiB).
        std::array<std::byte, 3> size_vint_raw{};
        std::size_t size_vint_len = 0;
        std::uint64_t header_size = 0;
        for (std::size_t i = 0; i < 3; ++i) {
            std::byte b{};
            if (auto r = stream.read_exact(std::span<std::byte>(&b, 1)); !r) {
                return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated RAR5 header size vint"));
            }
            size_vint_raw[i] = b;
            size_vint_len = i + 1;
            const auto v = std::to_integer<std::uint8_t>(b);
            header_size |= static_cast<std::uint64_t>(v & 0x7Fu) << (7u * i);
            if ((v & 0x80u) == 0u) {
                break;
            }
            if (i == 2) {
                return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 header size vint exceeds 3 bytes"));
            }
        }

        if (header_size == 0 || header_size > max_header_bytes) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "implausible RAR5 header size"));
        }

        auto cur_pos = stream.tell();
        if (!cur_pos) return std::unexpected(cur_pos.error());
        auto total_sz = stream.size();
        if (!total_sz) return std::unexpected(total_sz.error());
        if (*cur_pos > *total_sz || header_size > *total_sz - *cur_pos) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated RAR5 header body"));
        }

        std::vector<std::byte> body(static_cast<std::size_t>(header_size));
        if (auto r = stream.read_exact(body); !r) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated RAR5 header body"));
        }

        std::uint32_t computed_crc = 0;
        computed_crc = crypto.crc32_update(
            computed_crc,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(size_vint_raw.data()), size_vint_len));
        computed_crc = crypto.crc32_update(
            computed_crc,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()));
        if (computed_crc != stored_crc) {
            return std::unexpected(make_error(ErrorCode::ChecksumMismatch, "RAR5 block header CRC32 mismatch"));
        }

        auto pos_res = stream.tell();
        if (!pos_res) return std::unexpected(pos_res.error());
        auto parsed = parse_common_fields(std::move(body), *pos_res);
        if (!parsed) return std::unexpected(parsed.error());
        return std::optional<Rar5RawBlock>{std::move(*parsed)};
    }

    // Encrypted header: 16-byte IV followed by AES-256-CBC encrypted (CRC32 || size_vint || body) padded to 16 bytes.
    std::array<std::byte, 16> iv_raw{};
    auto first = stream.read(std::span<std::byte>(iv_raw.data(), 1));
    if (!first) return std::unexpected(first.error());
    if (*first == 0) {
        return std::optional<Rar5RawBlock>{std::nullopt};
    }
    if (auto rest = stream.read_exact(std::span<std::byte>(iv_raw.data() + 1, 15)); !rest) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated encrypted RAR5 header IV"));
    }

    std::array<std::uint8_t, 16> iv{};
    std::memcpy(iv.data(), iv_raw.data(), 16);

    std::array<std::uint8_t, 16> first_block{};
    ZeroBytesOnExit first_block_guard(first_block.data(), first_block.size());
    if (auto r = stream.read_exact(std::as_writable_bytes(std::span<std::uint8_t>(first_block))); !r) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated encrypted RAR5 header block"));
    }
    crypto.aes256_cbc_decrypt_inplace(header_key->aes_key, iv, first_block);

    const auto vint_res = decode_vint(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(first_block.data() + 4), 12));
    if (!vint_res || vint_res->bytes_read > 3 || vint_res->value == 0 || vint_res->value > max_header_bytes) {
        return std::unexpected(make_error(ErrorCode::WrongPassword, "encrypted RAR5 header failed validation"));
    }

    const std::size_t head_len = 4u + vint_res->bytes_read;
    const std::size_t total_plain = head_len + static_cast<std::size_t>(vint_res->value);
    const std::size_t padded_len = ((total_plain + 15u) / 16u) * 16u;

    if (padded_len > 16u) {
        auto cur_pos = stream.tell();
        if (!cur_pos) return std::unexpected(cur_pos.error());
        auto total_sz = stream.size();
        if (!total_sz) return std::unexpected(total_sz.error());
        const std::uint64_t need = static_cast<std::uint64_t>(padded_len - 16u);
        if (*cur_pos > *total_sz || need > *total_sz - *cur_pos) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated encrypted RAR5 header body"));
        }
    }

    std::vector<std::uint8_t> decrypted(padded_len);
    ZeroBytesOnExit decrypted_guard(decrypted.data(), decrypted.size());
    std::memcpy(decrypted.data(), first_block.data(), 16);
    if (padded_len > 16) {
        auto rest_span = std::span<std::uint8_t>(decrypted.data() + 16, padded_len - 16);
        if (auto r = stream.read_exact(std::as_writable_bytes(rest_span)); !r) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated encrypted RAR5 header body"));
        }
        crypto.aes256_cbc_decrypt_inplace(header_key->aes_key, iv, rest_span);
    }

    const std::uint32_t stored_crc = read_le32_u8(decrypted.data());
    const std::uint32_t computed_crc = crypto.crc32_update(
        0u,
        std::span<const std::uint8_t>(decrypted.data() + 4, total_plain - 4));
    if (computed_crc != stored_crc) {
        return std::unexpected(make_error(ErrorCode::WrongPassword, "encrypted RAR5 header CRC32 mismatch"));
    }

    std::vector<std::byte> body(static_cast<std::size_t>(vint_res->value));
    std::memcpy(body.data(), decrypted.data() + head_len, body.size());

    auto pos_res = stream.tell();
    if (!pos_res) return std::unexpected(pos_res.error());
    auto parsed = parse_common_fields(std::move(body), *pos_res);
    if (!parsed) return std::unexpected(parsed.error());
    return std::optional<Rar5RawBlock>{std::move(*parsed)};
}

Result<Rar5MainHeader> parse_rar5_main_header(const Rar5RawBlock& block) {
    ByteCursor cur(std::span<const std::byte>(block.body.data() + block.body_pos, block.extra_offset - block.body_pos));
    auto aflags = cur.read_vint();
    if (!aflags) return std::unexpected(aflags.error());

    Rar5MainHeader out;
    out.is_volume = (*aflags & 0x01u) != 0u;
    out.has_volume_number = (*aflags & 0x02u) != 0u;
    out.is_solid = (*aflags & 0x04u) != 0u;
    out.has_recovery = (*aflags & 0x08u) != 0u;
    out.is_locked = (*aflags & 0x10u) != 0u;
    if (out.has_volume_number) {
        auto vn = cur.read_vint();
        if (!vn) return std::unexpected(vn.error());
        out.volume_number = *vn;
    }
    return out;
}

Result<Rar5EncryptParams> parse_rar5_archive_encrypt_header(const Rar5RawBlock& block) {
    ByteCursor cur(std::span<const std::byte>(block.body.data() + block.body_pos, block.extra_offset - block.body_pos));
    auto ver = cur.read_vint();
    if (!ver) return std::unexpected(ver.error());
    if (*ver != 0u) {
        return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unsupported RAR5 encryption version"));
    }
    auto eflags = cur.read_vint();
    if (!eflags) return std::unexpected(eflags.error());
    auto kdf_log = cur.read_u8();
    if (!kdf_log) return std::unexpected(kdf_log.error());
    auto salt = cur.read_bytes(16);
    if (!salt) return std::unexpected(salt.error());

    Rar5EncryptParams params;
    params.kdf_log = *kdf_log;
    std::memcpy(params.salt.data(), salt->data(), 16);
    if ((*eflags & 0x01u) != 0u) {
        auto chk = cur.read_bytes(12);
        if (!chk) return std::unexpected(chk.error());
        std::array<std::uint8_t, 12> arr{};
        std::memcpy(arr.data(), chk->data(), 12);
        params.password_check = arr;
    }
    return params;
}

Result<Rar5ParsedFileHeader> parse_rar5_file_header(const Rar5RawBlock& block) {
    ByteCursor cur(std::span<const std::byte>(block.body.data() + block.body_pos, block.extra_offset - block.body_pos));

    auto fflags = cur.read_vint();
    if (!fflags) return std::unexpected(fflags.error());
    auto unpacked_size = cur.read_vint();
    if (!unpacked_size) return std::unexpected(unpacked_size.error());
    auto attributes = cur.read_vint();
    if (!attributes) return std::unexpected(attributes.error());

    std::optional<std::int64_t> mtime_secs;
    std::uint32_t mtime_nanos = 0;
    if ((*fflags & 0x02u) != 0u) {
        auto u = cur.read_le32();
        if (!u) return std::unexpected(u.error());
        mtime_secs = static_cast<std::int64_t>(*u);
    }

    std::optional<std::uint32_t> crc32;
    if ((*fflags & 0x04u) != 0u) {
        auto c = cur.read_le32();
        if (!c) return std::unexpected(c.error());
        crc32 = *c;
    }

    auto comp = cur.read_vint();
    if (!comp) return std::unexpected(comp.error());
    auto host_os = cur.read_vint();
    if (!host_os) return std::unexpected(host_os.error());
    (void)host_os;

    auto name_len = cur.read_vint();
    if (!name_len) return std::unexpected(name_len.error());
    if (*name_len > cur.remaining()) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 filename length exceeds header body"));
    }
    auto name_bytes = cur.read_bytes(static_cast<std::size_t>(*name_len));
    if (!name_bytes) return std::unexpected(name_bytes.error());

    const auto algo = static_cast<std::uint8_t>(*comp & 0x3Fu);
    const bool is_solid = (*comp & 0x40u) != 0u;
    const auto method = static_cast<std::uint8_t>((*comp >> 7u) & 0x07u);
    if (method > 5u) {
        return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unsupported RAR5 compression method"));
    }

    std::uint64_t dict_size = 0;
    std::uint8_t effective_algo = algo;
    if (algo == 0u) {
        const auto dict_power = static_cast<unsigned>((*comp >> 10u) & 0x0Fu);
        dict_size = std::uint64_t{0x20000u} << dict_power;
    } else if (algo == 1u) {
        const std::uint64_t raw_power = (*comp >> 10u) & 0x1Fu;
        if (method != 0u && raw_power > 23u) {
            return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unsupported RAR5 dictionary size exponent"));
        }
        const auto dict_power = static_cast<unsigned>(std::min<std::uint64_t>(raw_power, 23u));
        const std::uint64_t base = std::uint64_t{0x20000u} << dict_power;
        const std::uint64_t inc = (*comp >> 15u) & 0x1Fu;
        dict_size = base + (base / 32u) * inc;
        if ((*comp & (std::uint64_t{1} << 20u)) != 0u) {
            effective_algo = 0u;
        }
    } else {
        return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unsupported RAR5 compression algorithm version"));
    }

    Rar5ParsedFileHeader parsed;
    parsed.effective_algo = effective_algo;
    EntryInfo& e = parsed.info;
    e.raw_name.assign(name_bytes->begin(), name_bytes->end());
    e.name.assign(reinterpret_cast<const char*>(name_bytes->data()), name_bytes->size());
    e.is_directory = (*fflags & 0x01u) != 0u;
    e.size_unknown = (*fflags & 0x08u) != 0u;
    e.unpacked_size = e.size_unknown ? 0u : *unpacked_size;
    e.packed_size = block.data_size;
    e.attributes = *attributes;
    e.dictionary_size = dict_size;
    e.method = method;
    e.algorithm_version = algo;
    e.is_solid = is_solid;
    e.split_before = (block.flags & kRar5FlagSplitBefore) != 0u;
    e.split_after = (block.flags & kRar5FlagSplitAfter) != 0u;
    e.mtime_unix_seconds = mtime_secs;
    e.mtime_nanoseconds = mtime_nanos;
    e.crc32 = crc32;

    // Parse extra area records: (record_size, record_type, payload)
    const std::span<const std::byte> extra(
        block.body.data() + block.extra_offset,
        block.body.size() - block.extra_offset);
    ByteCursor xcur(extra);
    while (!xcur.eof()) {
        auto rsize = xcur.read_vint();
        if (!rsize) return std::unexpected(rsize.error());
        if (*rsize > xcur.remaining()) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 extra record overflows extra area"));
        }
        auto rec_bytes = xcur.read_bytes(static_cast<std::size_t>(*rsize));
        if (!rec_bytes) return std::unexpected(rec_bytes.error());

        ByteCursor rcur(*rec_bytes);
        auto rtype = rcur.read_vint();
        if (!rtype) return std::unexpected(rtype.error());

        switch (*rtype) {
            case 1u: {
                // File encryption extra record
                e.is_encrypted = true;
                auto ever = rcur.read_vint();
                if (!ever) return std::unexpected(ever.error());
                if (*ever != 0u) {
                    return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unsupported RAR5 file encryption version"));
                }
                auto efl = rcur.read_vint();
                if (!efl) return std::unexpected(efl.error());
                auto kdf_log = rcur.read_u8();
                if (!kdf_log) return std::unexpected(kdf_log.error());
                auto salt = rcur.read_bytes(16);
                if (!salt) return std::unexpected(salt.error());
                auto iv = rcur.read_bytes(16);
                if (!iv) return std::unexpected(iv.error());

                Rar5EncryptParams params;
                params.kdf_log = *kdf_log;
                std::memcpy(params.salt.data(), salt->data(), 16);
                std::memcpy(params.iv.data(), iv->data(), 16);
                params.tweaked_checksums = (*efl & 0x02u) != 0u;
                if ((*efl & 0x01u) != 0u) {
                    auto chk = rcur.read_bytes(12);
                    if (!chk) return std::unexpected(chk.error());
                    std::array<std::uint8_t, 12> arr{};
                    std::memcpy(arr.data(), chk->data(), 12);
                    params.password_check = arr;
                }
                parsed.encrypt = params;
                break;
            }
            case 2u: {
                // File hash extra record (type 0 = BLAKE2sp)
                auto htype = rcur.read_vint();
                if (!htype) return std::unexpected(htype.error());
                if (*htype == 0u) {
                    auto digest = rcur.read_bytes(32);
                    if (!digest) return std::unexpected(digest.error());
                    std::array<std::uint8_t, 32> arr{};
                    std::memcpy(arr.data(), digest->data(), 32);
                    e.blake2sp = arr;
                }
                break;
            }
            case 3u: {
                // High-precision file time extra record
                auto tflags = rcur.read_vint();
                if (!tflags) return std::unexpected(tflags.error());
                if ((*tflags & 0x02u) != 0u) {
                    if ((*tflags & 0x01u) != 0u) {
                        // Unix seconds + optional nanoseconds
                        auto secs = rcur.read_le32();
                        if (!secs) return std::unexpected(secs.error());
                        std::uint32_t nanos = 0;
                        if ((*tflags & 0x10u) != 0u) {
                            const std::size_t skip_fields =
                                ((*tflags & 0x04u) != 0u ? 1u : 0u) +
                                ((*tflags & 0x08u) != 0u ? 1u : 0u);
                            if (rcur.remaining() < skip_fields * 4u + 4u) {
                                return std::unexpected(make_error(ErrorCode::CorruptHeader, "truncated RAR5 unix nanosecond timestamp"));
                            }
                            (void)rcur.skip(skip_fields * 4u);
                            auto ns = rcur.read_le32();
                            if (!ns) return std::unexpected(ns.error());
                            const std::uint32_t masked_ns = *ns & 0x3FFFFFFFu;
                            if (masked_ns >= 1000000000u) {
                                return std::unexpected(make_error(ErrorCode::CorruptHeader, "invalid RAR5 unix nanosecond timestamp"));
                            }
                            nanos = masked_ns;
                        }
                        e.mtime_unix_seconds = static_cast<std::int64_t>(*secs);
                        e.mtime_nanoseconds = nanos;
                    } else {
                        auto ft = rcur.read_le64();
                        if (!ft) return std::unexpected(ft.error());
                        std::int64_t secs = 0;
                        std::uint32_t nanos = 0;
                        filetime_to_unix(*ft, secs, nanos);
                        e.mtime_unix_seconds = secs;
                        e.mtime_nanoseconds = nanos;
                    }
                }
                break;
            }
            case 5u: {
                // Redirection record: type (1=Unix sym, 2=Win sym, 3=junction, 4=hardlink, 5=file copy), flags, name_len, target
                auto rdtype = rcur.read_vint();
                if (!rdtype) return std::unexpected(rdtype.error());
                auto rdflags = rcur.read_vint();
                if (!rdflags) return std::unexpected(rdflags.error());
                (void)rdflags;
                auto tlen = rcur.read_vint();
                if (!tlen) return std::unexpected(tlen.error());
                if (*tlen > rcur.remaining()) {
                    return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 redirect target overflows record"));
                }
                auto tbytes = rcur.read_bytes(static_cast<std::size_t>(*tlen));
                if (!tbytes) return std::unexpected(tbytes.error());
                e.redirect_target = std::string(reinterpret_cast<const char*>(tbytes->data()), tbytes->size());
                if (*rdtype == 5u) {
                    parsed.is_file_copy = true;
                    e.is_link = false;
                } else {
                    parsed.is_file_copy = false;
                    e.is_link = true;
                }
                break;
            }
            default:
                break;
        }
    }

    return parsed;
}

Result<bool> parse_rar5_end_has_next_volume(const Rar5RawBlock& block) {
    ByteCursor cur(std::span<const std::byte>(block.body.data() + block.body_pos, block.extra_offset - block.body_pos));
    if (cur.eof()) {
        return false;
    }
    auto eflags = cur.read_vint();
    if (!eflags) {
        return false;
    }
    return (*eflags & 0x01u) != 0u;
}

} // namespace unrarun::detail

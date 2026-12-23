// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar4/rar4_reader.hpp"

#include "core/endian.hpp"
#include "crypto/rar_legacy_crypto.hpp"
#include "crypto/secure_zero.hpp"
#include "format/rar4/bit_input.hpp"
#include "format/rar4/unpack15.hpp"
#include "format/rar4/unpack20.hpp"
#include "format/rar4/unpack29.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <functional>
#include <limits>
#include <mutex>
#include <thread>
#include <vector>

namespace unrarun::detail {

namespace {

constexpr std::size_t kDecryptBufSize = std::size_t{64} << 10;
constexpr std::size_t kStoreChunkSize = std::size_t{64} << 10;

[[nodiscard]] bool is_cancelled(const std::atomic<bool>* flag) noexcept {
    return flag != nullptr && flag->load(std::memory_order_relaxed);
}

struct SolidChainTask {
    std::size_t start = 0;
    std::size_t end = 0;
};

struct LeaseGuard {
    std::optional<ParallelSinkLease> lease;
    bool committed = false;

    LeaseGuard() = default;
    LeaseGuard(const LeaseGuard&) = delete;
    LeaseGuard& operator=(const LeaseGuard&) = delete;

    ~LeaseGuard() noexcept {
        if (lease.has_value() && !committed && lease->abort) {
            try {
                lease->abort();
            } catch (...) {
            }
        }
    }
};

struct ThreadPoolGuard {
    std::vector<std::thread>& threads;

    ~ThreadPoolGuard() noexcept {
        for (auto& t : threads) {
            if (t.joinable()) {
                t.join();
            }
        }
    }
};

[[nodiscard]] std::uint16_t read_u16_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(p[0]) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8u));
}

[[nodiscard]] Result<std::size_t> read_exact_or_eof(
    SeekableStream& stream,
    std::span<std::uint8_t> out) {
    std::size_t done = 0;
    while (done < out.size()) {
        auto got = stream.read(std::span<std::byte>(
            reinterpret_cast<std::byte*>(out.data() + done),
            out.size() - done));
        if (!got) {
            return std::unexpected(got.error());
        }
        if (*got == 0u) {
            break;
        }
        done += *got;
    }
    return done;
}

class PlainRar4Source final : public rar4::Rar4ByteSource {
public:
    explicit PlainRar4Source(SliceReader reader) : reader_(reader) {}

    Result<std::size_t> read(std::span<std::uint8_t> out) override {
        return reader_.read(std::span<std::byte>(
            reinterpret_cast<std::byte*>(out.data()),
            out.size()));
    }

private:
    SliceReader reader_;
};

class Rar15ByteSource final : public rar4::Rar4ByteSource {
public:
    Rar15ByteSource(SliceReader reader, std::span<const std::uint8_t> password)
        : reader_(reader), dec_(password) {}

    Result<std::size_t> read(std::span<std::uint8_t> out) override {
        auto got = reader_.read(std::span<std::byte>(
            reinterpret_cast<std::byte*>(out.data()),
            out.size()));
        if (!got) {
            return std::unexpected(got.error());
        }
        if (*got > 0u) {
            dec_.decrypt_inplace(out.subspan(0, *got));
        }
        return *got;
    }

private:
    SliceReader reader_;
    Rar15Decryptor dec_;
};

class Rar20ByteSource final : public rar4::Rar4ByteSource {
public:
    Rar20ByteSource(SliceReader reader, std::span<const std::uint8_t> password)
        : reader_(reader), dec_(password), buf_(kDecryptBufSize) {}

    ~Rar20ByteSource() override {
        if (!buf_.empty()) {
            secure_zero(buf_.data(), buf_.size());
        }
    }

    Result<std::size_t> read(std::span<std::uint8_t> out) override {
        if (out.empty()) {
            return std::size_t{0};
        }
        if (pos_ == len_) {
            if (eof_) {
                return std::size_t{0};
            }
            std::size_t filled = 0;
            while (filled < buf_.size()) {
                auto got = reader_.read(std::span<std::byte>(
                    reinterpret_cast<std::byte*>(buf_.data() + filled),
                    buf_.size() - filled));
                if (!got) {
                    return std::unexpected(got.error());
                }
                if (*got == 0u) {
                    eof_ = true;
                    break;
                }
                filled += *got;
                if ((filled % 16u) == 0u && filled >= 4096u) {
                    break;
                }
            }
            if (eof_ && (filled % 16u) != 0u) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptData,
                    "RAR20 encrypted stream has non-block-aligned trailing bytes"));
            }
            if (filled == 0u) {
                return std::size_t{0};
            }
            if (auto r = dec_.decrypt_inplace(std::span<std::uint8_t>(buf_.data(), filled)); !r) {
                return std::unexpected(r.error());
            }
            pos_ = 0u;
            len_ = filled;
        }
        const std::size_t take = std::min(out.size(), len_ - pos_);
        std::memcpy(out.data(), buf_.data() + pos_, take);
        pos_ += take;
        return take;
    }

private:
    SliceReader reader_;
    Rar20Decryptor dec_;
    std::vector<std::uint8_t> buf_;
    std::size_t pos_ = 0;
    std::size_t len_ = 0;
    bool eof_ = false;
};

class Aes128SingleSaltSource final : public rar4::Rar4ByteSource {
public:
    Aes128SingleSaltSource(
        SliceReader reader,
        const CryptoBackend& crypto,
        const Rar4DerivedKeys& keys)
        : reader_(reader),
          crypto_(&crypto),
          key_(keys.aes_key),
          iv_(keys.iv),
          buf_(kDecryptBufSize) {}

    ~Aes128SingleSaltSource() override {
        secure_zero(key_.data(), key_.size());
        secure_zero(iv_.data(), iv_.size());
        if (!buf_.empty()) {
            secure_zero(buf_.data(), buf_.size());
        }
    }

    Result<std::size_t> read(std::span<std::uint8_t> out) override {
        if (out.empty()) {
            return std::size_t{0};
        }
        if (pos_ == len_) {
            if (eof_) {
                return std::size_t{0};
            }
            std::size_t filled = 0;
            while (filled < buf_.size()) {
                auto got = reader_.read(std::span<std::byte>(
                    reinterpret_cast<std::byte*>(buf_.data() + filled),
                    buf_.size() - filled));
                if (!got) {
                    return std::unexpected(got.error());
                }
                if (*got == 0u) {
                    eof_ = true;
                    break;
                }
                filled += *got;
                if ((filled % 16u) == 0u && filled >= 4096u) {
                    break;
                }
            }
            if (eof_ && (filled % 16u) != 0u) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptData,
                    "RAR4 AES-128 encrypted stream has non-block-aligned trailing bytes"));
            }
            if (filled == 0u) {
                return std::size_t{0};
            }
            crypto_->aes128_cbc_decrypt_inplace(
                key_,
                iv_,
                std::span<std::uint8_t>(buf_.data(), filled));
            pos_ = 0u;
            len_ = filled;
        }
        const std::size_t take = std::min(out.size(), len_ - pos_);
        std::memcpy(out.data(), buf_.data() + pos_, take);
        pos_ += take;
        return take;
    }

private:
    SliceReader reader_;
    const CryptoBackend* crypto_ = nullptr;
    std::array<std::uint8_t, 16> key_{};
    std::array<std::uint8_t, 16> iv_{};
    std::vector<std::uint8_t> buf_;
    std::size_t pos_ = 0;
    std::size_t len_ = 0;
    bool eof_ = false;
};

class Aes128MultiSaltSource final : public rar4::Rar4ByteSource {
public:
    Aes128MultiSaltSource(
        VolumeSet& volumes,
        std::vector<DataSlice> slices,
        std::vector<Rar4DerivedKeys> keys,
        const CryptoBackend& crypto)
        : volumes_(&volumes),
          slices_(std::move(slices)),
          keys_(std::move(keys)),
          crypto_(&crypto),
          buf_(kDecryptBufSize) {}

    ~Aes128MultiSaltSource() override {
        secure_zero(cur_key_.data(), cur_key_.size());
        secure_zero(cur_iv_.data(), cur_iv_.size());
        if (!buf_.empty()) {
            secure_zero(buf_.data(), buf_.size());
        }
    }

    Result<std::size_t> read(std::span<std::uint8_t> out) override {
        if (out.empty()) {
            return std::size_t{0};
        }
        while (pos_ == len_) {
            if (idx_ >= slices_.size()) {
                return std::size_t{0};
            }
            const DataSlice& sl = slices_[idx_];
            const std::uint64_t left = (sl.size > used_) ? (sl.size - used_) : 0u;
            if (left == 0u) {
                ++idx_;
                used_ = 0u;
                have_key_ = false;
                continue;
            }
            if ((left % 16u) != 0u) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptData,
                    "RAR4 multi-salt encrypted slice has non-block-aligned trailing bytes"));
            }
            if (!have_key_) {
                cur_key_ = keys_[idx_].aes_key;
                cur_iv_ = keys_[idx_].iv;
                have_key_ = true;
            }
            const std::size_t want = static_cast<std::size_t>(
                std::min<std::uint64_t>(left, static_cast<std::uint64_t>(buf_.size()))) & ~std::size_t{15};
            DataSlice sub{sl.volume_index, sl.offset + used_, static_cast<std::uint64_t>(want)};
            SliceReader sr(*volumes_, std::span<const DataSlice>(&sub, 1u));
            std::size_t done = 0u;
            while (done < want) {
                auto got = sr.read(std::span<std::byte>(
                    reinterpret_cast<std::byte*>(buf_.data() + done),
                    want - done));
                if (!got) {
                    return std::unexpected(got.error());
                }
                if (*got == 0u) {
                    return std::unexpected(make_error(ErrorCode::UnexpectedEof, "truncated encrypted RAR4 volume slice"));
                }
                done += *got;
            }
            crypto_->aes128_cbc_decrypt_inplace(
                cur_key_,
                cur_iv_,
                std::span<std::uint8_t>(buf_.data(), want));
            used_ += static_cast<std::uint64_t>(want);
            pos_ = 0u;
            len_ = want;
        }
        const std::size_t take = std::min(out.size(), len_ - pos_);
        std::memcpy(out.data(), buf_.data() + pos_, take);
        pos_ += take;
        return take;
    }

private:
    VolumeSet* volumes_ = nullptr;
    std::vector<DataSlice> slices_;
    std::vector<Rar4DerivedKeys> keys_;
    const CryptoBackend* crypto_ = nullptr;
    std::size_t idx_ = 0;
    std::uint64_t used_ = 0;
    bool have_key_ = false;
    std::array<std::uint8_t, 16> cur_key_{};
    std::array<std::uint8_t, 16> cur_iv_{};
    std::vector<std::uint8_t> buf_;
    std::size_t pos_ = 0;
    std::size_t len_ = 0;
};

[[nodiscard]] bool is_non_content_entry(const EntryInfo& e) noexcept {
    return e.is_directory || e.is_link;
}

[[nodiscard]] Error map_encrypted_decode_error(
    bool encrypted,
    Error err) {
    if (!encrypted) {
        return err;
    }
    if (err.code == ErrorCode::CorruptData ||
        err.code == ErrorCode::ChecksumMismatch) {
        return make_error(ErrorCode::WrongPassword, "wrong password or corrupt encrypted RAR4 data");
    }
    return err;
}

[[nodiscard]] VoidResult copy_stored(
    rar4::Rar4ByteSource& src,
    std::uint64_t unpacked_size,
    const ExtractOptions& options,
    const std::function<VoidResult(std::span<const std::uint8_t>)>& emit) {
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(
        std::min<std::uint64_t>(unpacked_size, static_cast<std::uint64_t>(kStoreChunkSize))));
    std::uint64_t remaining = unpacked_size;
    while (remaining > 0u) {
        if (is_cancelled(options.cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, static_cast<std::uint64_t>(buf.size())));
        auto got = src.read(std::span<std::uint8_t>(buf.data(), want));
        if (!got) {
            return std::unexpected(got.error());
        }
        if (*got == 0u) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR4 stored entry truncated"));
        }
        if (auto r = emit(std::span<const std::uint8_t>(buf.data(), *got)); !r) {
            return r;
        }
        remaining -= static_cast<std::uint64_t>(*got);
    }
    return {};
}

} // namespace

struct Rar4Reader::DecoderBundle {
    rar4::Unpack15 u15;
    rar4::Unpack20 u20;
    rar4::Unpack29 u29;
};

Rar4Reader::Rar4Reader(VolumeSet volumes, const OpenOptions& options, const CryptoBackend& crypto)
    : volumes_(std::move(volumes)),
      options_(options),
      crypto_(&crypto),
      kdf_cache_(crypto) {
    if (!volumes_.is_file_backed()) {
        stream_mutex_ = std::make_shared<std::mutex>();
    }
}

Result<std::unique_ptr<Rar4Reader>> Rar4Reader::open_stream(
    std::shared_ptr<SeekableStream> stream,
    std::uint64_t signature_offset,
    const OpenOptions& options,
    const CryptoBackend& crypto) {
    if (is_cancelled(options.cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    auto reader = std::unique_ptr<Rar4Reader>(new Rar4Reader(VolumeSet(std::move(stream)), options, crypto));
    auto more = reader->scan_volume(0u, signature_offset);
    if (!more) {
        return std::unexpected(more.error());
    }
    reader->chain_stored_members();
    reader->options_.cancel_flag = nullptr;
    return reader;
}

Result<std::unique_ptr<Rar4Reader>> Rar4Reader::open_file(
    const std::filesystem::path& path,
    std::uint64_t signature_offset,
    const OpenOptions& options,
    const CryptoBackend& crypto) {
    return open_file(path, nullptr, signature_offset, options, crypto);
}

Result<std::unique_ptr<Rar4Reader>> Rar4Reader::open_file(
    const std::filesystem::path& path,
    std::unique_ptr<FileStream> initial_stream,
    std::uint64_t signature_offset,
    const OpenOptions& options,
    const CryptoBackend& crypto) {
    if (is_cancelled(options.cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    std::vector<std::filesystem::path> initial_paths = {path};
    auto reader = std::unique_ptr<Rar4Reader>(
        new Rar4Reader(VolumeSet(std::move(initial_paths), std::move(initial_stream)), options, crypto));
    auto more_res = reader->scan_volume(0u, signature_offset);
    if (!more_res) {
        return std::unexpected(more_res.error());
    }

    if (reader->is_multi_volume_ && options.open_volumes) {
        if (auto naming_opt = VolumeNaming::parse(path)) {
            auto naming = naming_opt->first;
            const std::size_t opened_idx = naming_opt->second;
            bool more = *more_res;

            // If user opened a middle volume (e.g., .part2.rar or .r00), restart from volume 0.
            if (opened_idx != 0u) {
                auto first_path = naming.path_for(0u);
                if (first_path.empty()) {
                    return std::unexpected(make_error(
                        ErrorCode::MissingVolume,
                        "first volume path exceeds naming scheme range"));
                }
                std::error_code ec;
                bool first_exists = std::filesystem::exists(first_path, ec);
                if (ec) {
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed to stat first volume: " + ec.message()));
                }
                if (!first_exists && naming.style == VolumeNaming::Style::NewParts && naming.digit_width > 1u) {
                    VolumeNaming fallback = naming;
                    fallback.digit_width = 1u;
                    const auto fallback_path = fallback.path_for(0u);
                    std::error_code ec2;
                    const bool fallback_exists = std::filesystem::exists(fallback_path, ec2);
                    if (ec2) {
                        return std::unexpected(make_error(
                            ErrorCode::IoError,
                            "failed to stat first volume: " + ec2.message()));
                    }
                    if (fallback_exists) {
                        naming = std::move(fallback);
                        first_path = fallback_path;
                        first_exists = true;
                    }
                }
                if (!first_exists) {
                    return std::unexpected(make_error(
                        ErrorCode::MissingVolume,
                        "first volume of RAR4 archive set is missing"));
                }
                auto first_stream = FileStream::open(first_path);
                if (!first_stream) {
                    return std::unexpected(make_error(
                        ErrorCode::MissingVolume,
                        "failed to open first RAR4 volume"));
                }
                auto sig = scan_rar_signature(**first_stream, options.allow_sfx, options.limits.max_sfx_scan_bytes);
                if (!sig || sig->format != DetectedFormat::Rar4) {
                    return std::unexpected(make_error(
                        ErrorCode::CorruptHeader,
                        "first volume is not a valid RAR4 archive"));
                }

                reader = std::unique_ptr<Rar4Reader>(new Rar4Reader(
                    VolumeSet(std::vector<std::filesystem::path>{first_path}, std::move(*first_stream)),
                    options,
                    crypto));
                auto r0 = reader->scan_volume(0u, sig->offset);
                if (!r0) {
                    return std::unexpected(r0.error());
                }
                more = *r0;
            }

            std::size_t next_vol = 1u;
            while (more) {
                if (is_cancelled(options.cancel_flag)) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                if (options.limits.max_volumes > 0u &&
                    reader->volumes_.volume_count() >= options.limits.max_volumes) {
                    return std::unexpected(make_error(
                        ErrorCode::LimitExceeded,
                        "multi-volume count exceeds DecodeLimits"));
                }
                const auto next_path = naming.path_for(next_vol);
                if (next_path.empty()) {
                    break;
                }
                std::error_code ec;
                const bool next_exists = std::filesystem::exists(next_path, ec);
                if (ec) {
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed to stat continuation volume: " + ec.message()));
                }
                if (!next_exists) {
                    // Leave split_after=true on incomplete entry so extraction reports MissingVolume cleanly.
                    break;
                }
                std::uint64_t next_sig_offset = 0u;
                {
                    auto s = FileStream::open(next_path);
                    if (!s) {
                        break;
                    }
                    auto sig = scan_rar_signature(**s, false, 0u);
                    if (!sig || sig->format != DetectedFormat::Rar4) {
                        return std::unexpected(make_error(
                            ErrorCode::CorruptHeader,
                            "continuation volume is not a valid RAR4 file"));
                    }
                    next_sig_offset = sig->offset;
                }
                const std::uint32_t vol_idx = reader->volumes_.add_volume_path(next_path);
                auto rm = reader->scan_volume(vol_idx, next_sig_offset);
                if (!rm) {
                    return std::unexpected(rm.error());
                }
                more = *rm;
                ++next_vol;
            }
        }
    }

    reader->chain_stored_members();
    reader->options_.cancel_flag = nullptr;
    return reader;
}

Result<Rar4DerivedKeys> Rar4Reader::resolve_keys(
    std::span<const std::uint8_t, rar4::kSaltSize> salt) const {
    if (!options_.password.has_value() || options_.password->empty()) {
        return std::unexpected(make_error(
            ErrorCode::PasswordRequired,
            "password required to decrypt RAR4 archive"));
    }
    return kdf_cache_.get_or_derive(*options_.password, salt);
}

Result<std::optional<Rar4Reader::RawBlock>> Rar4Reader::read_block(
    SeekableStream& stream,
    bool header_crypt,
    std::uint64_t file_size,
    std::uint64_t pos) {
    if (pos >= file_size) {
        return std::optional<RawBlock>{std::nullopt};
    }

    RawBlock blk;
    if (header_crypt) {
        std::array<std::uint8_t, rar4::kSaltSize> salt{};
        auto salt_got = read_exact_or_eof(stream, salt);
        if (!salt_got) {
            return std::unexpected(salt_got.error());
        }
        if (*salt_got == 0u) {
            return std::optional<RawBlock>{std::nullopt};
        }
        if (*salt_got < salt.size()) {
            return std::unexpected(make_error(
                ErrorCode::CorruptHeader,
                "truncated RAR4 encrypted header salt"));
        }
        auto keys_res = resolve_keys(salt);
        if (!keys_res) {
            return std::unexpected(keys_res.error());
        }
        std::array<std::uint8_t, 16> iv = keys_res->iv;
        std::array<std::uint8_t, 16> first{};
        auto first_got = read_exact_or_eof(stream, first);
        if (!first_got) {
            secure_zero(iv.data(), iv.size());
            return std::unexpected(first_got.error());
        }
        if (*first_got < first.size()) {
            secure_zero(iv.data(), iv.size());
            return std::unexpected(make_error(
                ErrorCode::CorruptHeader,
                "truncated RAR4 encrypted header block"));
        }
        crypto_->aes128_cbc_decrypt_inplace(keys_res->aes_key, iv, first);

        const std::uint8_t type = first[2];
        const std::uint16_t head_size = read_u16_le(first.data() + 5u);
        if (head_size < rar4::kMinBlockHeaderSize || !rar4::is_known_block_type(type)) {
            secure_zero(iv.data(), iv.size());
            secure_zero(first.data(), first.size());
            return std::unexpected(make_error(
                ErrorCode::WrongPassword,
                "wrong password or invalid RAR4 encrypted header"));
        }
        if (options_.limits.max_header_bytes > 0u &&
            static_cast<std::size_t>(head_size) > options_.limits.max_header_bytes) {
            secure_zero(iv.data(), iv.size());
            secure_zero(first.data(), first.size());
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "RAR4 block header exceeds DecodeLimits::max_header_bytes"));
        }

        const std::size_t padded = ((static_cast<std::size_t>(head_size) + 15u) / 16u) * 16u;
        blk.head.resize(padded, 0u);
        std::memcpy(blk.head.data(), first.data(), first.size());
        secure_zero(first.data(), first.size());

        if (padded > 16u) {
            const auto tail = std::span<std::uint8_t>(blk.head.data() + 16u, padded - 16u);
            auto tail_got = read_exact_or_eof(stream, tail);
            if (!tail_got) {
                secure_zero(iv.data(), iv.size());
                secure_zero(blk.head.data(), blk.head.size());
                return std::unexpected(tail_got.error());
            }
            if (*tail_got < tail.size()) {
                secure_zero(iv.data(), iv.size());
                secure_zero(blk.head.data(), blk.head.size());
                return std::unexpected(make_error(
                    ErrorCode::CorruptHeader,
                    "truncated RAR4 encrypted header body"));
            }
            crypto_->aes128_cbc_decrypt_inplace(keys_res->aes_key, iv, tail);
        }
        secure_zero(iv.data(), iv.size());
        blk.head.resize(head_size);
        if (!rar4::verify_block_crc16(blk.head)) {
            secure_zero(blk.head.data(), blk.head.size());
            return std::unexpected(make_error(
                ErrorCode::WrongPassword,
                "RAR4 encrypted header CRC16 mismatch (wrong password)"));
        }
        blk.bytes_consumed = static_cast<std::uint64_t>(rar4::kSaltSize + padded);
    } else {
        std::array<std::uint8_t, rar4::kMinBlockHeaderSize> prefix{};
        auto got = read_exact_or_eof(stream, prefix);
        if (!got) {
            return std::unexpected(got.error());
        }
        if (*got == 0u) {
            return std::optional<RawBlock>{std::nullopt};
        }
        if (*got < prefix.size()) {
            return std::unexpected(make_error(
                ErrorCode::CorruptHeader,
                "truncated RAR4 block header"));
        }
        const std::uint16_t head_size = read_u16_le(prefix.data() + 5u);
        if (head_size < rar4::kMinBlockHeaderSize) {
            return std::unexpected(make_error(
                ErrorCode::CorruptHeader,
                "invalid RAR4 block header size"));
        }
        if (options_.limits.max_header_bytes > 0u &&
            static_cast<std::size_t>(head_size) > options_.limits.max_header_bytes) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "RAR4 block header exceeds DecodeLimits::max_header_bytes"));
        }
        blk.head.resize(head_size, 0u);
        std::memcpy(blk.head.data(), prefix.data(), prefix.size());
        if (head_size > rar4::kMinBlockHeaderSize) {
            const auto tail = std::span<std::uint8_t>(
                blk.head.data() + rar4::kMinBlockHeaderSize,
                static_cast<std::size_t>(head_size - rar4::kMinBlockHeaderSize));
            auto tail_got = read_exact_or_eof(stream, tail);
            if (!tail_got) {
                return std::unexpected(tail_got.error());
            }
            if (*tail_got < tail.size()) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptHeader,
                    "truncated RAR4 block header body"));
            }
        }
        if (blk.head[2] != rar4::kBlockEnd && !rar4::verify_block_crc16(blk.head)) {
            return std::unexpected(make_error(
                ErrorCode::CorruptHeader,
                "RAR4 block header CRC16 mismatch"));
        }
        blk.bytes_consumed = static_cast<std::uint64_t>(head_size);
    }

    auto raw_res = rar4::parse_raw_block_header(blk.head);
    if (!raw_res) {
        return std::unexpected(raw_res.error());
    }
    blk.header = *raw_res;
    return std::optional<RawBlock>{std::move(blk)};
}

Result<bool> Rar4Reader::scan_volume(std::uint32_t vol_idx, std::uint64_t sig_offset) {
    auto vol_res = volumes_.volume(vol_idx);
    if (!vol_res) {
        return std::unexpected(vol_res.error());
    }
    SeekableStream* stream = *vol_res;
    auto size_res = stream->size();
    if (!size_res) {
        return std::unexpected(size_res.error());
    }
    const std::uint64_t file_size = *size_res;
    if (sig_offset > file_size || rar4::kRar4Signature.size() > file_size - sig_offset) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 signature past EOF"));
    }

    std::uint64_t pos = sig_offset + rar4::kRar4Signature.size();
    if (auto s = stream->seek(pos); !s) {
        return std::unexpected(s.error());
    }

    bool header_crypt = false;
    while (true) {
        if (is_cancelled(options_.cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        auto blk_res = read_block(*stream, header_crypt, file_size, pos);
        if (!blk_res) {
            return std::unexpected(blk_res.error());
        }
        if (!blk_res->has_value()) {
            return is_multi_volume_ && !entries_.empty() && entries_.back().split_after;
        }
        const RawBlock& blk = **blk_res;
        if (blk.bytes_consumed > std::numeric_limits<std::uint64_t>::max() - pos) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 block offset overflow"));
        }
        pos += blk.bytes_consumed;

        std::uint64_t data_size = blk.header.has_add_size
            ? static_cast<std::uint64_t>(blk.header.add_size)
            : std::uint64_t{0};

        switch (blk.header.type) {
            case rar4::kBlockMain: {
                auto mh = rar4::parse_main_header(blk.head);
                if (!mh) {
                    return std::unexpected(mh.error());
                }
                is_multi_volume_ = is_multi_volume_ || mh->is_volume;
                is_solid_ = is_solid_ || mh->is_solid;
                if (mh->has_encrypted_headers) {
                    has_encrypted_headers_ = true;
                    if (!options_.password.has_value() || options_.password->empty()) {
                        return std::unexpected(make_error(
                            ErrorCode::PasswordRequired,
                            "password required to decrypt RAR4 archive headers"));
                    }
                    header_crypt = true;
                }
                break;
            }
            case rar4::kBlockFile: {
                auto fh_res = rar4::parse_file_header(blk.head);
                if (!fh_res) {
                    return std::unexpected(fh_res.error());
                }
                rar4::FileHeader& fh = *fh_res;
                data_size = fh.packed_size;
                if (data_size > file_size || pos > file_size - data_size) {
                    return std::unexpected(make_error(
                        ErrorCode::CorruptHeader,
                        "RAR4 file data extends past EOF"));
                }

                if (options_.limits.max_entries > 0u) {
                    const std::size_t slice_cap =
                        (options_.limits.max_volumes > std::numeric_limits<std::size_t>::max() - options_.limits.max_entries)
                            ? std::numeric_limits<std::size_t>::max()
                            : (options_.limits.max_entries + options_.limits.max_volumes);
                    if (total_slices_ >= slice_cap) {
                        return std::unexpected(make_error(
                            ErrorCode::LimitExceeded,
                            "RAR4 file-header slice count exceeds DecodeLimits"));
                    }
                }

                const SliceMeta sm{DataSlice{vol_idx, pos, data_size}, fh.salt};
                if (fh.split_before && !entries_.empty() && entries_.back().split_after &&
                    entries_.back().name == fh.name) {
                    EntryInfo& prev = entries_.back();
                    EntryMeta& prev_meta = meta_.back();
                    if (!prev_meta.slices.empty() && prev_meta.slices.back().slice.volume_index == vol_idx) {
                        return std::unexpected(make_error(
                            ErrorCode::CorruptHeader,
                            "RAR4 split file continuation cannot reside in the same volume"));
                    }
                    if (options_.limits.max_volumes > 0u &&
                        prev_meta.slices.size() >= options_.limits.max_volumes) {
                        return std::unexpected(make_error(
                            ErrorCode::LimitExceeded,
                            "RAR4 split file slice count exceeds DecodeLimits::max_volumes"));
                    }
                    const std::uint64_t fh_unpacked = fh.is_directory ? std::uint64_t{0} : fh.unpacked_size;
                    const std::uint64_t fh_dict = fh.is_directory ? std::uint64_t{0} : fh.dictionary_size;
                    if (prev.is_directory != fh.is_directory ||
                        prev.is_link != fh.is_symlink ||
                        prev.is_encrypted != fh.is_encrypted ||
                        prev.is_solid != fh.is_solid ||
                        prev.unpacked_size != fh_unpacked ||
                        prev.method != fh.method ||
                        prev.dictionary_size != fh_dict ||
                        prev_meta.unpack_version != fh.unpack_version) {
                        return std::unexpected(make_error(
                            ErrorCode::CorruptHeader,
                            "RAR4 split file continuation metadata mismatch"));
                    }
                    if (data_size > std::numeric_limits<std::uint64_t>::max() - prev.packed_size) {
                        return std::unexpected(make_error(
                            ErrorCode::CorruptHeader,
                            "RAR4 split file packed size overflow"));
                    }
                    prev_meta.slices.push_back(sm);
                    ++total_slices_;
                    prev.packed_size += data_size;
                    prev.split_after = fh.split_after;
                    if (!fh.split_after && !prev.is_directory) {
                        prev.crc32 = fh.file_crc;
                    }
                } else {
                    if (options_.limits.max_entries > 0u && entries_.size() >= options_.limits.max_entries) {
                        return std::unexpected(make_error(
                            ErrorCode::LimitExceeded,
                            "RAR4 entry count exceeds DecodeLimits"));
                    }
                    EntryInfo info;
                    info.name = std::move(fh.name);
                    info.raw_name = std::move(fh.raw_name);
                    info.is_directory = fh.is_directory;
                    info.is_link = fh.is_symlink;
                    info.is_encrypted = fh.is_encrypted;
                    info.is_solid = fh.is_solid;
                    info.split_before = fh.split_before;
                    info.split_after = fh.split_after;
                    info.size_unknown = false;
                    info.unpacked_size = fh.is_directory ? std::uint64_t{0} : fh.unpacked_size;
                    info.packed_size = data_size;
                    info.attributes = static_cast<std::uint64_t>(fh.attributes);
                    info.dictionary_size = fh.is_directory ? std::uint64_t{0} : fh.dictionary_size;
                    info.method = fh.method;
                    info.algorithm_version = fh.unpack_version;
                    info.mtime_unix_seconds = fh.mtime_unix_seconds;
                    info.mtime_nanoseconds = fh.mtime_nanoseconds;
                    if (fh.dos_time != 0u) {
                        info.dos_time = fh.dos_time;
                    }
                    if (!fh.is_directory) {
                        info.crc32 = fh.file_crc;
                    }
                    EntryMeta meta;
                    meta.unpack_version = fh.unpack_version;
                    meta.slices.push_back(sm);
                    entries_.push_back(std::move(info));
                    meta_.push_back(std::move(meta));
                    ++total_slices_;
                }
                break;
            }
            case rar4::kBlockSub: {
                if ((blk.header.flags & rar4::kFileFlagLarge) != 0u) {
                    auto fh_res = rar4::parse_file_header(blk.head);
                    if (fh_res) {
                        data_size = fh_res->packed_size;
                    }
                }
                break;
            }
            case rar4::kBlockEnd: {
                return (blk.header.flags & rar4::kEndFlagNextVolume) != 0u;
            }
            default: {
                // Legacy comment/auth/recovery/sub/signature/unknown blocks are skipped.
                break;
            }
        }

        if (data_size > 0u) {
            if (data_size > file_size || pos > file_size - data_size) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptHeader,
                    "RAR4 block data area extends past EOF"));
            }
            pos += data_size;
            if (auto s = stream->seek(pos); !s) {
                return std::unexpected(s.error());
            }
        }
    }
}

void Rar4Reader::chain_stored_members() noexcept {
    // Stored members inside a solid stream may lack LHD_SOLID; mark them so solid chains stay intact.
    std::size_t first_compressed = entries_.size();
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        if (!entries_[i].is_directory && !entries_[i].is_link && entries_[i].method != 0u) {
            first_compressed = i;
            break;
        }
    }
    if (first_compressed == entries_.size()) {
        return;
    }
    bool next_solid = false;
    for (std::size_t i = entries_.size(); i > first_compressed; --i) {
        EntryInfo& e = entries_[i - 1u];
        if (e.is_directory || e.is_link) {
            continue;
        }
        if (e.method != 0u) {
            next_solid = e.is_solid;
        } else if (next_solid) {
            e.is_solid = true;
        }
    }
}

bool Rar4Reader::needs_password() const noexcept {
    if (has_encrypted_headers_) {
        return true;
    }
    return std::any_of(entries_.begin(), entries_.end(), [](const EntryInfo& e) {
        return e.is_encrypted;
    });
}

VoidResult Rar4Reader::verify_password(const std::atomic<bool>* cancel_flag) const {
    if (is_cancelled(cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    if (!needs_password()) {
        return {};
    }
    if (!options_.password.has_value() || options_.password->empty()) {
        return std::unexpected(make_error(
            ErrorCode::PasswordRequired,
            "password required to decrypt RAR4 archive"));
    }

    constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();
    auto saturating_add = [](std::uint64_t a, std::uint64_t b) noexcept -> std::uint64_t {
        return (b > kMaxU64 - a) ? kMaxU64 : (a + b);
    };

    // Choose the complete non-empty encrypted entry with the smallest cumulative solid-prefix
    // decode cost (preferring chain heads on ties).
    std::size_t probe = entries_.size();
    std::size_t best_start = 0u;
    std::uint64_t best_cost = kMaxU64;
    bool best_is_chain_head = false;
    bool skipped_incomplete_chain = false;

    bool has_active_chain = false;
    std::size_t cur_start = 0u;
    std::uint64_t cur_cost = 0u;
    bool cur_incomplete = false;
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        const EntryInfo& e = entries_[i];
        if (is_non_content_entry(e)) {
            continue;
        }
        if (!has_active_chain || !e.is_solid) {
            cur_start = i;
            cur_cost = 0u;
            cur_incomplete = false;
            has_active_chain = true;
        }
        cur_incomplete = cur_incomplete || e.split_before || e.split_after;
        cur_cost = saturating_add(cur_cost, e.unpacked_size);

        if (!e.is_encrypted || e.split_before || e.split_after) {
            continue;
        }
        // Decoders return immediately for 0-byte output without reading ciphertext.
        if (e.unpacked_size == 0u) {
            continue;
        }
        if (cur_incomplete) {
            skipped_incomplete_chain = true;
            continue;
        }
        const bool is_chain_head = (cur_start == i);
        const bool better =
            probe == entries_.size() ||
            cur_cost < best_cost ||
            (cur_cost == best_cost && is_chain_head && !best_is_chain_head);
        if (better) {
            best_cost = cur_cost;
            best_start = cur_start;
            best_is_chain_head = is_chain_head;
            probe = i;
        }
    }
    if (probe == entries_.size()) {
        // Header decryption already succeeded if has_encrypted_headers_ is true.
        if (has_encrypted_headers_) {
            return {};
        }
        const bool has_incomplete = skipped_incomplete_chain ||
            std::any_of(entries_.begin(), entries_.end(), [](const EntryInfo& e) {
                return e.is_encrypted && (e.split_before || e.split_after);
            });
        if (has_incomplete) {
            return std::unexpected(make_error(
                ErrorCode::MissingVolume,
                "cannot verify RAR4 password because encrypted entry is incomplete"));
        }
        // Without encrypted headers, RAR4 has no password-verification MAC; empty-output-only
        // encrypted entries produce zero bytes for CRC verification and cannot prove a wrong password.
        return {};
    }

    ExtractOptions probe_opts;
    probe_opts.verify_checksum = true;
    probe_opts.cancel_flag = cancel_flag;

    std::uint64_t total_decoded = 0u;
    const DecodedBudget budget{&total_decoded, nullptr, options_.limits.max_total_unpacked_bytes};

    VolumeSet probe_vols = volumes_.clone_for_worker(stream_mutex_, 1u);
    DecoderBundle decoders;
    for (std::size_t i = best_start; i <= probe; ++i) {
        if (is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        if (is_non_content_entry(entries_[i])) {
            continue;
        }
        if (auto r = decode_single_member(
                probe_vols, i, decoders, nullptr, probe_opts, budget, cancel_flag);
            !r) {
            return r;
        }
    }
    return {};
}

std::size_t Rar4Reader::solid_chain_start(std::size_t index) const noexcept {
    std::size_t start = index;
    while (start > 0u) {
        if (is_non_content_entry(entries_[start]) || !entries_[start].is_solid) {
            break;
        }
        std::size_t prev = start - 1u;
        while (prev > 0u && is_non_content_entry(entries_[prev])) {
            --prev;
        }
        if (is_non_content_entry(entries_[prev])) {
            break;
        }
        start = prev;
    }
    return start;
}

std::size_t Rar4Reader::solid_chain_end(std::size_t chain_start) const noexcept {
    const std::size_t n = entries_.size();
    std::size_t end = chain_start + 1u;
    if (is_non_content_entry(entries_[chain_start])) {
        return end;
    }
    while (end < n) {
        std::size_t next_file = end;
        while (next_file < n && is_non_content_entry(entries_[next_file])) {
            ++next_file;
        }
        if (next_file < n && entries_[next_file].is_solid) {
            end = next_file + 1u;
            continue;
        }
        break;
    }
    return end;
}

VoidResult Rar4Reader::decode_single_member(
    VolumeSet& volumes,
    std::size_t index,
    DecoderBundle& decoders,
    Sink* sink,
    const ExtractOptions& options,
    const DecodedBudget& budget,
    const std::atomic<bool>* external_cancel) const {
    const EntryInfo& entry = entries_[index];
    const EntryMeta& meta = meta_[index];

    if (entry.is_directory || entry.is_link) {
        return {};
    }
    if (is_cancelled(external_cancel) || is_cancelled(options.cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    if (options_.limits.max_entry_unpacked_bytes > 0u &&
        entry.unpacked_size > options_.limits.max_entry_unpacked_bytes) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            "RAR4 entry unpacked size exceeds DecodeLimits"));
    }
    if (entry.split_before || entry.split_after) {
        return std::unexpected(make_error(
            ErrorCode::MissingVolume,
            "RAR4 archive entry is incomplete (missing volume)"));
    }
    if (entry.is_encrypted && (!options_.password.has_value() || options_.password->empty())) {
        return std::unexpected(make_error(
            ErrorCode::PasswordRequired,
            "password required to decrypt RAR4 entry"));
    }
    if (entry.method == 0u && entry.unpacked_size == 0u) {
        return {};
    }
    if (entry.method != 0u && entry.unpacked_size == 0u && entry.packed_size == 0u) {
        return {};
    }

    std::vector<DataSlice> raw_slices;
    raw_slices.reserve(meta.slices.size());
    for (const auto& sm : meta.slices) {
        raw_slices.push_back(sm.slice);
    }

    std::unique_ptr<rar4::Rar4ByteSource> source;
    if (entry.is_encrypted) {
        if (!options_.password.has_value() || options_.password->empty()) {
            return std::unexpected(make_error(
                ErrorCode::PasswordRequired,
                "password required to decrypt RAR4 entry"));
        }
        const auto pw_bytes = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(options_.password->data()),
            options_.password->size());

        if (meta.unpack_version <= 15u) {
            source = std::make_unique<Rar15ByteSource>(SliceReader(volumes, raw_slices), pw_bytes);
        } else if (meta.unpack_version == 20u || meta.unpack_version == 26u) {
            source = std::make_unique<Rar20ByteSource>(SliceReader(volumes, raw_slices), pw_bytes);
        } else if (meta.unpack_version >= 29u) {
            if (meta.slices.empty()) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptHeader,
                    "encrypted RAR4 entry has no data slices"));
            }
            bool all_have_salt = true;
            bool same_salt = true;
            for (std::size_t i = 0; i < meta.slices.size(); ++i) {
                if (!meta.slices[i].salt.has_value()) {
                    all_have_salt = false;
                    break;
                }
                if (i > 0u && *meta.slices[i].salt != *meta.slices[0].salt) {
                    same_salt = false;
                }
            }
            if (!all_have_salt) {
                return std::unexpected(make_error(
                    ErrorCode::UnsupportedFeature,
                    "encrypted RAR3/4 entry without salt header is unsupported"));
            }
            if (same_salt) {
                auto keys_res = resolve_keys(*meta.slices[0].salt);
                if (!keys_res) {
                    return std::unexpected(keys_res.error());
                }
                source = std::make_unique<Aes128SingleSaltSource>(
                    SliceReader(volumes, raw_slices), *crypto_, *keys_res);
            } else {
                std::vector<Rar4DerivedKeys> slice_keys;
                slice_keys.reserve(meta.slices.size());
                for (const auto& sm : meta.slices) {
                    if (is_cancelled(external_cancel) || is_cancelled(options.cancel_flag)) {
                        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                    }
                    auto keys_res = resolve_keys(*sm.salt);
                    if (!keys_res) {
                        return std::unexpected(keys_res.error());
                    }
                    slice_keys.push_back(*keys_res);
                }
                source = std::make_unique<Aes128MultiSaltSource>(
                    volumes, std::move(raw_slices), std::move(slice_keys), *crypto_);
            }
        } else {
            return std::unexpected(make_error(
                ErrorCode::UnsupportedFeature,
                "unsupported RAR4 encryption version"));
        }
    } else {
        source = std::make_unique<PlainRar4Source>(SliceReader(volumes, raw_slices));
    }

    std::uint32_t crc = 0u;
    const bool check_crc = options.verify_checksum && entry.crc32.has_value();

    auto on_output = [&](std::span<const std::uint8_t> chunk) -> VoidResult {
        if (is_cancelled(external_cancel)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        if (!budget.reserve(static_cast<std::uint64_t>(chunk.size()))) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "total decoded bytes exceed DecodeLimits::max_total_unpacked_bytes"));
        }
        if (check_crc && !chunk.empty()) {
            crc = crypto_->crc32_update(crc, chunk);
        }
        if (sink != nullptr && !chunk.empty()) {
            return sink->write(std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(chunk.data()),
                chunk.size()));
        }
        return {};
    };

    VoidResult dec_res;
    if (entry.method == 0u) {
        dec_res = copy_stored(*source, entry.unpacked_size, options, on_output);
    } else if (meta.unpack_version == 15u) {
        dec_res = decoders.u15.decode(
            *source, entry.unpacked_size, entry.is_solid, options_.limits, options.cancel_flag, on_output);
    } else if (meta.unpack_version == 20u || meta.unpack_version == 26u) {
        dec_res = decoders.u20.decode(
            *source, entry.unpacked_size, entry.is_solid, options_.limits, options.cancel_flag, on_output);
    } else if (meta.unpack_version == 29u || meta.unpack_version == 36u) {
        dec_res = decoders.u29.decode(
            *source, entry.unpacked_size, entry.is_solid, options_.limits, options.cancel_flag, on_output);
    } else {
        return std::unexpected(make_error(
            ErrorCode::UnsupportedFeature,
            "unsupported RAR4 unpack version"));
    }

    if (!dec_res) {
        return std::unexpected(map_encrypted_decode_error(
            entry.is_encrypted,
            std::move(dec_res.error())));
    }

    if (check_crc && crc != *entry.crc32) {
        return std::unexpected(map_encrypted_decode_error(
            entry.is_encrypted,
            make_error(ErrorCode::ChecksumMismatch, "RAR4 CRC32 mismatch for entry: " + entry.name)));
    }
    return {};
}

VoidResult Rar4Reader::extract_entry(
    std::size_t index,
    Sink& sink,
    const ExtractOptions& options) {
    if (index >= entries_.size()) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "entry index out of range"));
    }
    if (entries_[index].is_directory || entries_[index].is_link) {
        return {};
    }

    std::uint64_t total_decoded = 0u;
    const DecodedBudget budget{&total_decoded, nullptr, options_.limits.max_total_unpacked_bytes};

    DecoderBundle decoders;
    const std::size_t start = solid_chain_start(index);
    for (std::size_t i = start; i <= index; ++i) {
        if (is_cancelled(options.cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        if (entries_[i].is_directory || entries_[i].is_link) {
            continue;
        }
        Sink* target = (i == index) ? &sink : nullptr;
        if (auto r = decode_single_member(volumes_, i, decoders, target, options, budget); !r) {
            return r;
        }
    }
    return {};
}

VoidResult Rar4Reader::extract_stream(
    const Archive::BeginCallback& on_begin,
    const Archive::EndCallback& on_end,
    const ExtractOptions& options) {
    const std::size_t n = entries_.size();
    DecoderBundle decoders;
    std::uint64_t total_decoded = 0u;
    const DecodedBudget budget{&total_decoded, nullptr, options_.limits.max_total_unpacked_bytes};

    std::size_t i = 0u;
    while (i < n) {
        const std::size_t chain_start = i;
        const std::size_t chain_end = solid_chain_end(chain_start);

        for (std::size_t j = chain_start; j < chain_end; ++j) {
            if (is_cancelled(options.cancel_flag)) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }
            const EntryInfo& e = entries_[j];
            Sink* sink = nullptr;
            if (on_begin) {
                auto begin_res = on_begin(j, e);
                if (!begin_res) {
                    return std::unexpected(begin_res.error());
                }
                sink = *begin_res;
            }
            if (e.is_directory || e.is_link) {
                if (on_end) {
                    if (auto er = on_end(j, e); !er) {
                        return er;
                    }
                }
                continue;
            }

            const bool has_solid_follower = (j + 1u < chain_end);
            if (sink == nullptr && !has_solid_follower) {
                continue;
            }

            if (auto r = decode_single_member(volumes_, j, decoders, sink, options, budget); !r) {
                return r;
            }
            if (sink != nullptr && on_end) {
                if (auto er = on_end(j, e); !er) {
                    return er;
                }
            }
        }
        i = chain_end;
    }
    return {};
}

VoidResult Rar4Reader::extract_parallel(
    const ParallelBeginCallback& on_begin,
    const ExtractOptions& options) {
    const std::atomic<bool>* external_cancel = options.cancel_flag;
    if (is_cancelled(external_cancel)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }

    const std::size_t n = entries_.size();
    std::vector<SolidChainTask> tasks;
    std::size_t i = 0u;
    while (i < n) {
        const std::size_t chain_start = i;
        const std::size_t chain_end = solid_chain_end(chain_start);
        bool has_file = false;
        for (std::size_t j = chain_start; j < chain_end; ++j) {
            if (!entries_[j].is_directory && !entries_[j].is_link) {
                has_file = true;
                break;
            }
        }
        if (has_file) {
            tasks.push_back(SolidChainTask{chain_start, chain_end});
        }
        i = chain_end;
    }

    if (tasks.empty()) {
        return {};
    }

    const std::uint32_t workers = resolve_worker_threads(options.threads);
    const std::uint64_t max_total = options_.limits.max_total_unpacked_bytes;

    // Pre-warm KDF cache & reject bad passwords before spawning workers (avoids KDF thundering herd
    // and prevents 0-byte encrypted files from committing before another thread detects WrongPassword).
    if (workers > 1u && tasks.size() > 1u && needs_password()) {
        if (auto pv = verify_password(external_cancel); !pv) {
            return pv;
        }
    }

    std::atomic<bool> stop_flag{false};
    std::mutex err_mu;
    std::optional<Error> first_error;

    auto check_cancel = [&]() noexcept -> bool {
        if (is_cancelled(external_cancel)) {
            stop_flag.store(true, std::memory_order_relaxed);
            return true;
        }
        return stop_flag.load(std::memory_order_relaxed);
    };

    auto record_error = [&](Error err) {
        {
            std::lock_guard lock(err_mu);
            if (!first_error.has_value()) {
                first_error = std::move(err);
            } else if (first_error->code == ErrorCode::Cancelled &&
                       err.code != ErrorCode::Cancelled &&
                       !is_cancelled(external_cancel)) {
                first_error = std::move(err);
            }
        }
        stop_flag.store(true, std::memory_order_relaxed);
    };

    auto run_chain = [&](VolumeSet& vols,
                         DecoderBundle& decoders,
                         const SolidChainTask& task,
                         const ExtractOptions& run_opts,
                         const DecodedBudget& budget) -> VoidResult {
        for (std::size_t j = task.start; j < task.end; ++j) {
            if (entries_[j].is_directory || entries_[j].is_link) {
                continue;
            }
            if (check_cancel()) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }

            LeaseGuard guard;
            if (on_begin) {
                auto begin_res = on_begin(j, entries_[j]);
                if (!begin_res) {
                    return std::unexpected(begin_res.error());
                }
                guard.lease = std::move(*begin_res);
            }
            if (check_cancel()) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }

            bool has_follower = false;
            for (std::size_t k = j + 1u; k < task.end; ++k) {
                if (!entries_[k].is_directory && !entries_[k].is_link) {
                    has_follower = true;
                    break;
                }
            }

            Sink* sink = guard.lease.has_value() ? guard.lease->sink.get() : nullptr;
            if (sink == nullptr && !has_follower) {
                if (guard.lease.has_value()) {
                    if (guard.lease->commit) {
                        if (auto cr = guard.lease->commit(); !cr) {
                            return cr;
                        }
                    }
                    guard.committed = true;
                }
                continue;
            }

            if (auto dr = decode_single_member(vols, j, decoders, sink, run_opts, budget, external_cancel); !dr) {
                return dr;
            }
            if (check_cancel()) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }
            if (guard.lease.has_value()) {
                if (guard.lease->commit) {
                    if (auto cr = guard.lease->commit(); !cr) {
                        return cr;
                    }
                }
                guard.committed = true;
            }
        }
        return {};
    };

    if (workers <= 1u || tasks.size() <= 1u) {
        std::uint64_t seq_budget = 0u;
        const DecodedBudget budget{&seq_budget, nullptr, max_total};
        DecoderBundle decoders;
        ExtractOptions run_opts = options;
        run_opts.cancel_flag = &stop_flag;
        for (const auto& task : tasks) {
            if (check_cancel()) {
                record_error(make_error(ErrorCode::Cancelled, "operation cancelled"));
                break;
            }
            try {
                if (auto res = run_chain(volumes_, decoders, task, run_opts, budget); !res) {
                    record_error(std::move(res.error()));
                    break;
                }
            } catch (const std::exception& ex) {
                record_error(make_error(ErrorCode::IoError, ex.what()));
                break;
            } catch (...) {
                record_error(make_error(ErrorCode::IoError, "unknown exception during extraction"));
                break;
            }
        }
    } else {
        std::atomic<std::uint64_t> atomic_budget{0u};
        std::atomic<std::size_t> next_task{0u};
        const std::size_t thread_count = std::min<std::size_t>(workers, tasks.size());
        const std::size_t max_open_vols = worker_max_open_volumes(workers);
        std::vector<std::thread> pool;
        pool.reserve(thread_count);
        {
            ThreadPoolGuard pool_guard{pool};
            try {
                for (std::size_t t = 0u; t < thread_count; ++t) {
                    pool.emplace_back([&]() {
                        try {
                            VolumeSet worker_vols = volumes_.clone_for_worker(stream_mutex_, max_open_vols);
                            DecoderBundle decoders;
                            const DecodedBudget budget{nullptr, &atomic_budget, max_total};
                            ExtractOptions worker_opts = options;
                            worker_opts.cancel_flag = &stop_flag;
                            while (true) {
                                if (check_cancel()) {
                                    record_error(make_error(ErrorCode::Cancelled, "operation cancelled"));
                                    break;
                                }
                                const std::size_t idx = next_task.fetch_add(1u, std::memory_order_relaxed);
                                if (idx >= tasks.size()) {
                                    break;
                                }
                                if (auto res = run_chain(worker_vols, decoders, tasks[idx], worker_opts, budget); !res) {
                                    record_error(std::move(res.error()));
                                    break;
                                }
                            }
                        } catch (const std::exception& ex) {
                            record_error(make_error(ErrorCode::IoError, ex.what()));
                        } catch (...) {
                            record_error(make_error(ErrorCode::IoError, "unknown exception in worker thread"));
                        }
                    });
                }
            } catch (const std::exception& ex) {
                record_error(make_error(ErrorCode::IoError, ex.what()));
            } catch (...) {
                record_error(make_error(ErrorCode::IoError, "failed to launch worker thread"));
            }
        }
    }

    if (first_error.has_value()) {
        return std::unexpected(*first_error);
    }
    return {};
}

} // namespace unrarun::detail

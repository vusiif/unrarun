// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar5/rar5_reader.hpp"

#include "crypto/blake2sp.hpp"
#include "crypto/secure_zero.hpp"
#include "format/rar5/headers.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <mutex>
#include <string_view>
#include <thread>
#include <unordered_map>

namespace unrarun::detail {

namespace {

class PlainPackedInput final : public PackedInput {
public:
    explicit PlainPackedInput(SliceReader reader) : reader_(reader) {}
    Result<std::size_t> read(std::span<std::byte> out) override { return reader_.read(out); }

private:
    SliceReader reader_;
};

class Aes256PackedInput final : public PackedInput {
public:
    Aes256PackedInput(
        SliceReader reader,
        const CryptoBackend& crypto,
        std::array<std::uint8_t, 32> key,
        std::array<std::uint8_t, 16> iv)
        : reader_(reader), crypto_(&crypto), key_(key), iv_(iv), buf_(std::size_t{64} << 10) {}

    ~Aes256PackedInput() override {
        secure_zero(key_.data(), key_.size());
        secure_zero(iv_.data(), iv_.size());
        if (!buf_.empty()) {
            secure_zero(buf_.data(), buf_.size());
        }
    }

    Result<std::size_t> read(std::span<std::byte> out) override {
        if (out.empty()) {
            return std::size_t{0};
        }
        if (pos_ == len_) {
            if (eof_) {
                return std::size_t{0};
            }
            std::size_t filled = 0;
            while (filled < buf_.size()) {
                auto got = reader_.read(std::span<std::byte>(buf_.data() + filled, buf_.size() - filled));
                if (!got) return std::unexpected(got.error());
                if (*got == 0) {
                    eof_ = true;
                    break;
                }
                filled += *got;
                if ((filled % 16u) == 0u && filled >= 4096u) {
                    break;
                }
            }
            if ((filled % 16u) != 0u) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptData,
                    "truncated AES-256-CBC ciphertext (not a multiple of 16 bytes)"));
            }
            if (filled == 0u) {
                return std::size_t{0};
            }
            crypto_->aes256_cbc_decrypt_inplace(
                key_,
                iv_,
                std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(buf_.data()), filled));
            pos_ = 0;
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
    std::array<std::uint8_t, 32> key_{};
    std::array<std::uint8_t, 16> iv_{};
    std::vector<std::byte> buf_;
    std::size_t pos_ = 0;
    std::size_t len_ = 0;
    bool eof_ = false;
};

struct ChecksumAccumulator {
    const CryptoBackend* crypto = nullptr;
    bool track_crc = false;
    bool track_blake2 = false;
    std::uint32_t crc = 0;
    Blake2spHasher blake2;

    void init(const CryptoBackend& backend, const EntryInfo& e) noexcept {
        crypto = &backend;
        track_crc = e.crc32.has_value();
        track_blake2 = e.blake2sp.has_value();
        crc = 0;
        if (track_blake2) {
            blake2.reset();
        }
    }

    void update(std::span<const std::byte> data) noexcept {
        if (track_crc) {
            crc = crypto->crc32_update(
                crc,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data.data()), data.size()));
        }
        if (track_blake2) {
            blake2.update(data);
        }
    }

    [[nodiscard]] bool verify(const EntryInfo& e, const Rar5EncryptParams* enc, const Rar5DerivedKeys* keys) const noexcept {
        const bool tweaked = (enc != nullptr && keys != nullptr && enc->tweaked_checksums);
        if (track_blake2 && e.blake2sp.has_value()) {
            const auto raw = blake2.finalize();
            const auto final_digest = tweaked ? rar5_tweak_blake2sp(*crypto, *keys, raw) : raw;
            if (!constant_time_equal(final_digest, *e.blake2sp)) {
                return false;
            }
        }
        if (track_crc && e.crc32.has_value()) {
            const std::uint32_t final_crc = tweaked ? rar5_tweak_crc32(*crypto, *keys, crc) : crc;
            if (final_crc != *e.crc32) {
                return false;
            }
        }
        return true;
    }
};

Error map_encrypted_decode_error(const Rar5EncryptParams* enc, Error err) {
    if (enc != nullptr && !enc->password_check.has_value() &&
        (err.code == ErrorCode::CorruptData || err.code == ErrorCode::ChecksumMismatch)) {
        return make_error(ErrorCode::WrongPassword, "wrong password or corrupt encrypted data");
    }
    return err;
}

std::string normalize_slashes(std::string_view s) {
    std::string out(s);
    std::replace(out.begin(), out.end(), '\\', '/');
    return out;
}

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

inline constexpr std::size_t kSmallCopyBufferLimit = std::size_t{1} << 20; // 1 MiB
inline constexpr std::size_t kStreamCopyTotalCacheLimit = std::size_t{16} << 20; // 16 MiB
inline constexpr std::size_t kSmallCopyWriteChunk = std::size_t{64} << 10; // 64 KiB
inline constexpr std::size_t kMaxFanoutBatch = 8u;

class NullSink final : public Sink {
public:
    VoidResult write(std::span<const std::byte>) override { return {}; }
};

class BoundedBufferSink final : public Sink {
public:
    BoundedBufferSink(std::size_t max_bytes, bool wipe_on_destroy)
        : max_bytes_(max_bytes), wipe_on_destroy_(wipe_on_destroy) {}

    ~BoundedBufferSink() override {
        if (wipe_on_destroy_ && !buf_.empty()) {
            secure_zero(buf_.data(), buf_.size());
        }
    }

    BoundedBufferSink(const BoundedBufferSink&) = delete;
    BoundedBufferSink& operator=(const BoundedBufferSink&) = delete;

    VoidResult write(std::span<const std::byte> data) override {
        if (data.size() > max_bytes_ - buf_.size()) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "file-copy temporary buffer exceeds limit"));
        }
        buf_.insert(buf_.end(), data.begin(), data.end());
        return {};
    }

    [[nodiscard]] std::span<const std::byte> data() const noexcept { return buf_; }

private:
    std::size_t max_bytes_ = 0;
    bool wipe_on_destroy_ = false;
    std::vector<std::byte> buf_;
};

class TeeSink final : public Sink {
public:
    TeeSink(Sink* primary, BoundedBufferSink* secondary) noexcept
        : primary_(primary), secondary_(secondary) {}

    VoidResult write(std::span<const std::byte> data) override {
        if (primary_ != nullptr) {
            if (auto wr = primary_->write(data); !wr) {
                return wr;
            }
        }
        if (secondary_ != nullptr) {
            if (auto wr = secondary_->write(data); !wr) {
                return wr;
            }
        }
        return {};
    }

private:
    Sink* primary_ = nullptr;
    BoundedBufferSink* secondary_ = nullptr;
};

struct FileCopyTargetGroup {
    std::size_t target_idx = 0;
    std::vector<std::size_t> copy_indices;
};

struct FileCopyChainGroup {
    std::size_t chain_start = 0;
    std::size_t max_target_idx = 0;
    std::vector<FileCopyTargetGroup> targets; // sorted strictly ascending by target_idx
};

} // namespace

Rar5Reader::Rar5Reader(VolumeSet volumes, const OpenOptions& options, const CryptoBackend& crypto)
    : volumes_(std::move(volumes)),
      options_(options),
      crypto_(&crypto),
      kdf_cache_(crypto) {}

Result<std::unique_ptr<Rar5Reader>> Rar5Reader::open_stream(
    std::shared_ptr<SeekableStream> stream,
    std::uint64_t signature_offset,
    const OpenOptions& options,
    const CryptoBackend& crypto) {
    auto reader = std::unique_ptr<Rar5Reader>(new Rar5Reader(VolumeSet(std::move(stream)), options, crypto));
    auto more = reader->scan_volume(0u, signature_offset);
    if (!more) {
        return std::unexpected(more.error());
    }
    reader->options_.cancel_flag = nullptr;
    return reader;
}

Result<std::unique_ptr<Rar5Reader>> Rar5Reader::open_file(
    const std::filesystem::path& path,
    std::uint64_t signature_offset,
    const OpenOptions& options,
    const CryptoBackend& crypto) {
    return open_file(path, nullptr, signature_offset, options, crypto);
}

Result<std::unique_ptr<Rar5Reader>> Rar5Reader::open_file(
    const std::filesystem::path& path,
    std::unique_ptr<FileStream> initial_stream,
    std::uint64_t signature_offset,
    const OpenOptions& options,
    const CryptoBackend& crypto) {
    if (options.cancel_flag != nullptr && options.cancel_flag->load(std::memory_order_relaxed)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    std::vector<std::filesystem::path> initial_paths = {path};
    auto reader = std::unique_ptr<Rar5Reader>(
        new Rar5Reader(VolumeSet(std::move(initial_paths), std::move(initial_stream)), options, crypto));
    auto more_res = reader->scan_volume(0u, signature_offset);
    if (!more_res) {
        return std::unexpected(more_res.error());
    }

    if (reader->is_multi_volume_ && options.open_volumes) {
        if (auto naming_opt = VolumeNaming::parse(path)) {
            auto naming = naming_opt->first;
            const std::size_t opened_idx = naming_opt->second;
            bool more = *more_res;

            // If user opened a middle volume (e.g., .part2.rar or .r00), restart cleanly from volume 0.
            if (opened_idx != 0u) {
                auto first_path = naming.path_for(0u);
                if (first_path.empty()) {
                    return std::unexpected(make_error(ErrorCode::MissingVolume, "first volume path exceeds naming scheme range"));
                }
                std::error_code ec;
                bool first_exists = std::filesystem::exists(first_path, ec);
                if (ec) {
                    return std::unexpected(make_error(ErrorCode::IoError, "failed to stat first volume: " + ec.message()));
                }
                if (!first_exists && naming.style == VolumeNaming::Style::NewParts && naming.digit_width > 1u) {
                    VolumeNaming fallback = naming;
                    fallback.digit_width = 1u;
                    const auto fallback_path = fallback.path_for(0u);
                    std::error_code ec2;
                    const bool fallback_exists = std::filesystem::exists(fallback_path, ec2);
                    if (ec2) {
                        return std::unexpected(make_error(ErrorCode::IoError, "failed to stat first volume: " + ec2.message()));
                    }
                    if (fallback_exists) {
                        naming = std::move(fallback);
                        first_path = fallback_path;
                        first_exists = true;
                    }
                }
                if (!first_exists) {
                    return std::unexpected(make_error(ErrorCode::MissingVolume, "first volume of archive set is missing"));
                }
                auto first_stream = FileStream::open(first_path);
                if (!first_stream) {
                    return std::unexpected(make_error(ErrorCode::MissingVolume, "failed to open first volume"));
                }
                auto sig = scan_rar_signature(**first_stream, options.allow_sfx, options.limits.max_sfx_scan_bytes);
                if (!sig || sig->format != DetectedFormat::Rar5) {
                    return std::unexpected(make_error(ErrorCode::CorruptHeader, "first volume is not a valid RAR5 archive"));
                }

                reader = std::unique_ptr<Rar5Reader>(new Rar5Reader(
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
                if (options.cancel_flag != nullptr && options.cancel_flag->load(std::memory_order_relaxed)) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                if (options.limits.max_volumes > 0 && reader->volumes_.volume_count() >= options.limits.max_volumes) {
                    return std::unexpected(make_error(ErrorCode::LimitExceeded, "multi-volume count exceeds DecodeLimits"));
                }
                const auto next_path = naming.path_for(next_vol);
                if (next_path.empty()) {
                    // Naming scheme exhausted (e.g., past .z99).
                    break;
                }
                std::error_code ec;
                const bool next_exists = std::filesystem::exists(next_path, ec);
                if (ec) {
                    return std::unexpected(make_error(ErrorCode::IoError, "failed to stat continuation volume: " + ec.message()));
                }
                if (!next_exists) {
                    // Leave split_after=true on incomplete entry so extraction reports MissingVolume cleanly.
                    break;
                }
                std::uint64_t next_sig_offset = 0;
                {
                    auto s = FileStream::open(next_path);
                    if (!s) {
                        break;
                    }
                    auto sig = scan_rar_signature(**s, false, 0);
                    if (!sig || sig->format != DetectedFormat::Rar5) {
                        return std::unexpected(make_error(ErrorCode::CorruptHeader, "continuation volume is not a valid RAR5 file"));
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

    reader->options_.cancel_flag = nullptr;
    return reader;
}

Result<Rar5DerivedKeys> Rar5Reader::resolve_keys(const Rar5EncryptParams& params) const {
    if (!options_.password.has_value() || options_.password->empty()) {
        return std::unexpected(make_error(ErrorCode::PasswordRequired, "password required to decrypt RAR5 archive"));
    }
    auto keys = kdf_cache_.get_or_derive(
        *options_.password, params.salt, params.kdf_log, options_.limits.max_kdf_log);
    if (!keys) {
        return std::unexpected(keys.error());
    }
    if (params.password_check.has_value() &&
        !rar5_password_check_matches(*crypto_, *keys, *params.password_check)) {
        return std::unexpected(make_error(ErrorCode::WrongPassword, "password check value mismatch"));
    }
    return *keys;
}

Result<bool> Rar5Reader::scan_volume(std::uint32_t vol_idx, std::uint64_t sig_offset) {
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

    if (auto s = stream->seek(sig_offset + kRar5Signature.size()); !s) {
        return std::unexpected(s.error());
    }

    std::optional<Rar5DerivedKeys> active_header_key;
    std::size_t block_index = 0;
    bool saw_encrypt_header = false;

    while (true) {
        if (options_.cancel_flag != nullptr && options_.cancel_flag->load(std::memory_order_relaxed)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        auto blk_res = read_rar5_block(
            *stream,
            active_header_key ? &*active_header_key : nullptr,
            *crypto_,
            options_.limits.max_header_bytes);
        if (!blk_res) {
            return std::unexpected(blk_res.error());
        }
        if (!blk_res->has_value()) {
            return false;
        }
        const Rar5RawBlock& blk = **blk_res;

        switch (blk.type) {
            case kRar5HeaderMain: {
                auto mh = parse_rar5_main_header(blk);
                if (!mh) return std::unexpected(mh.error());
                is_multi_volume_ = is_multi_volume_ || mh->is_volume;
                is_solid_ = is_solid_ || mh->is_solid;
                break;
            }
            case kRar5HeaderEncrypt: {
                if (saw_encrypt_header || block_index != 0u) {
                    return std::unexpected(make_error(
                        ErrorCode::CorruptHeader,
                        "RAR5 encryption header must appear at most once as the first block"));
                }
                saw_encrypt_header = true;
                auto ep = parse_rar5_archive_encrypt_header(blk);
                if (!ep) return std::unexpected(ep.error());
                has_encrypted_headers_ = true;
                header_encrypt_ = *ep;
                auto keys = resolve_keys(*ep);
                if (!keys) return std::unexpected(keys.error());
                active_header_key = *keys;
                break;
            }
            case kRar5HeaderFile: {
                if (blk.data_size > file_size || blk.data_offset > file_size - blk.data_size) {
                    return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 block data area extends past EOF"));
                }
                auto parsed = parse_rar5_file_header(blk);
                if (!parsed) return std::unexpected(parsed.error());

                if (options_.limits.max_entries > 0) {
                    const std::size_t slice_cap =
                        (options_.limits.max_volumes > std::numeric_limits<std::size_t>::max() - options_.limits.max_entries)
                            ? std::numeric_limits<std::size_t>::max()
                            : (options_.limits.max_entries + options_.limits.max_volumes);
                    if (total_slices_ >= slice_cap) {
                        return std::unexpected(make_error(
                            ErrorCode::LimitExceeded,
                            "archive file-header slice count exceeds DecodeLimits"));
                    }
                }

                const DataSlice slice{vol_idx, blk.data_offset, blk.data_size};
                const bool continued = parsed->info.split_before;

                if (continued && !entries_.empty() && entries_.back().split_after &&
                    entries_.back().name == parsed->info.name) {
                    EntryInfo& prev = entries_.back();
                    EntryMeta& prev_meta = meta_.back();
                    if (!prev_meta.slices.empty() && prev_meta.slices.back().volume_index == vol_idx) {
                        return std::unexpected(make_error(
                            ErrorCode::CorruptHeader,
                            "split file continuation cannot reside in the same volume"));
                    }
                    if (options_.limits.max_volumes > 0 && prev_meta.slices.size() >= options_.limits.max_volumes) {
                        return std::unexpected(make_error(
                            ErrorCode::LimitExceeded,
                            "split file slice count exceeds DecodeLimits::max_volumes"));
                    }
                    if (prev.is_directory != parsed->info.is_directory ||
                        prev.is_link != parsed->info.is_link ||
                        prev_meta.is_file_copy != parsed->is_file_copy ||
                        prev.is_encrypted != parsed->info.is_encrypted ||
                        prev.size_unknown != parsed->info.size_unknown ||
                        prev.unpacked_size != parsed->info.unpacked_size ||
                        prev.method != parsed->info.method ||
                        prev.dictionary_size != parsed->info.dictionary_size ||
                        prev_meta.effective_algo != parsed->effective_algo ||
                        prev.is_solid != parsed->info.is_solid) {
                        return std::unexpected(make_error(
                            ErrorCode::CorruptHeader,
                            "split file continuation metadata mismatch"));
                    }
                    if (blk.data_size > std::numeric_limits<std::uint64_t>::max() - prev.packed_size) {
                        return std::unexpected(make_error(ErrorCode::CorruptHeader, "split file packed size overflow"));
                    }
                    prev_meta.slices.push_back(slice);
                    ++total_slices_;
                    prev.packed_size += blk.data_size;
                    prev.split_after = parsed->info.split_after;
                    if (!parsed->info.split_after) {
                        // Final split part carries the whole-file checksums and tweaked-checksum flag.
                        if (parsed->info.crc32.has_value()) {
                            prev.crc32 = parsed->info.crc32;
                        }
                        if (parsed->info.blake2sp.has_value()) {
                            prev.blake2sp = parsed->info.blake2sp;
                        }
                        if (prev_meta.encrypt.has_value() && parsed->encrypt.has_value()) {
                            prev_meta.encrypt->tweaked_checksums = parsed->encrypt->tweaked_checksums;
                        }
                    }
                } else {
                    if (options_.limits.max_entries > 0 && entries_.size() >= options_.limits.max_entries) {
                        return std::unexpected(make_error(ErrorCode::LimitExceeded, "archive entry count exceeds DecodeLimits"));
                    }
                    EntryMeta m;
                    m.slices.push_back(slice);
                    m.encrypt = parsed->encrypt;
                    m.effective_algo = parsed->effective_algo;
                    m.is_file_copy = parsed->is_file_copy;
                    entries_.push_back(std::move(parsed->info));
                    meta_.push_back(std::move(m));
                    ++total_slices_;
                }
                break;
            }
            case kRar5HeaderService:
                // Service headers (CMT, QO, ACL, STM, RR) are safely skipped in v1.
                break;
            case kRar5HeaderEnd: {
                auto has_next = parse_rar5_end_has_next_volume(blk);
                if (!has_next) return std::unexpected(has_next.error());
                return *has_next;
            }
            default: {
                if ((blk.flags & kRar5FlagSkipUnknown) == 0u) {
                    return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unknown mandatory RAR5 block type"));
                }
                break;
            }
        }

        if (blk.data_size > 0) {
            if (blk.data_size > file_size || blk.data_offset > file_size - blk.data_size) {
                return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 block data area extends past EOF"));
            }
            if (auto s = stream->seek(blk.data_offset + blk.data_size); !s) {
                return std::unexpected(s.error());
            }
        }
        ++block_index;
    }
}

bool Rar5Reader::needs_password() const noexcept {
    if (has_encrypted_headers_) {
        return true;
    }
    return std::any_of(entries_.begin(), entries_.end(), [](const EntryInfo& e) {
        return e.is_encrypted;
    });
}

VoidResult Rar5Reader::verify_password(const std::atomic<bool>* cancel_flag) const {
    if (is_cancelled(cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    if (header_encrypt_.has_value()) {
        auto k = resolve_keys(*header_encrypt_);
        if (!k) return std::unexpected(k.error());
    }

    std::optional<std::size_t> probe_index;
    std::uint64_t probe_cost = std::numeric_limits<std::uint64_t>::max();
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        if (is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        const EntryInfo& e = entries_[i];
        const EntryMeta& m = meta_[i];
        if (!e.is_encrypted || !m.encrypt.has_value()) {
            continue;
        }
        auto k = resolve_keys(*m.encrypt);
        if (!k) return std::unexpected(k.error());

        if (!m.encrypt->password_check.has_value() &&
            !e.is_directory && !e.is_link && !m.is_file_copy &&
            !e.split_before && !e.split_after) {
            const bool verifiable = (e.crc32.has_value() || e.blake2sp.has_value())
                ? (e.unpacked_size > 0u || e.size_unknown || e.method != 0u)
                : (e.method != 0u);
            if (!verifiable) {
                continue;
            }
            const std::size_t start = solid_chain_start(i);
            const std::uint64_t cost = solid_chain_output_size(start, i);
            if (!probe_index.has_value() || cost < probe_cost) {
                probe_index = i;
                probe_cost = cost;
            }
        }
    }

    if (probe_index.has_value()) {
        if (is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        VolumeSet probe_vols = volumes_.clone_for_worker(nullptr, 1u);
        NullSink sink;
        ExtractOptions probe_opts;
        probe_opts.verify_checksum = true;
        probe_opts.cancel_flag = cancel_flag;
        std::uint64_t total_decoded = 0u;
        const DecodedBudget budget{&total_decoded, nullptr, options_.limits.max_total_unpacked_bytes};
        auto probe_res = extract_entry_internal(
            probe_vols, *probe_index, sink, probe_opts, budget, cancel_flag, /*charge_predecessors=*/true);
        if (!probe_res) {
            return probe_res;
        }
    }
    return {};
}

std::size_t Rar5Reader::solid_chain_start(std::size_t index) const noexcept {
    std::size_t start = index;
    while (start > 0 && entries_[start].is_solid) {
        --start;
    }
    return start;
}

std::uint64_t Rar5Reader::solid_chain_output_size(std::size_t start_idx, std::size_t end_inclusive) const noexcept {
    std::uint64_t total = 0;
    for (std::size_t i = start_idx; i <= end_inclusive && i < entries_.size(); ++i) {
        if (entries_[i].is_directory || entries_[i].is_link) {
            continue;
        }
        if (entries_[i].size_unknown) {
            return UINT64_MAX;
        }
        if (total > UINT64_MAX - entries_[i].unpacked_size) {
            return UINT64_MAX;
        }
        total += entries_[i].unpacked_size;
    }
    return total;
}

void Rar5Reader::ensure_copy_target_index() const {
    if (copy_target_index_ready_) {
        return;
    }
    copy_target_index_.clear();
    copy_target_index_.reserve(entries_.size());
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        if (!meta_[i].is_file_copy && !entries_[i].is_directory && !entries_[i].is_link) {
            copy_target_index_.try_emplace(normalize_slashes(entries_[i].name), i);
        }
    }
    copy_target_index_ready_ = true;
}

Result<std::size_t> Rar5Reader::resolve_file_copy_target(std::size_t index) const {
    const EntryInfo& entry = entries_[index];
    if (!entry.redirect_target.has_value()) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "file-copy entry missing target name"));
    }
    ensure_copy_target_index();
    const std::string wanted_target = normalize_slashes(*entry.redirect_target);
    const auto it = copy_target_index_.find(wanted_target);
    if (it == copy_target_index_.end() || it->second >= index) {
        return std::unexpected(make_error(
            ErrorCode::CorruptHeader,
            "file-copy target not found in archive: " + *entry.redirect_target));
    }
    return it->second;
}

VoidResult Rar5Reader::decode_single_member(
    VolumeSet& volumes,
    std::size_t index,
    Rar5Decoder& decoder,
    Sink* sink,
    const ExtractOptions& options,
    const DecodedBudget& budget,
    const std::atomic<bool>* external_cancel,
    bool charge_budget) const {
    const EntryInfo& entry = entries_[index];
    const EntryMeta& meta = meta_[index];

    if (entry.is_directory || entry.is_link) {
        return {};
    }
    if (is_cancelled(external_cancel) || is_cancelled(options.cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    if (meta.is_file_copy) {
        auto target_res = resolve_file_copy_target(index);
        if (!target_res) {
            return std::unexpected(target_res.error());
        }
        if (sink == nullptr) {
            return {};
        }
        return extract_entry_internal(
            volumes, *target_res, *sink, options, budget, external_cancel, /*charge_predecessors=*/false);
    }
    if (!entry.size_unknown && options_.limits.max_entry_unpacked_bytes > 0 &&
        entry.unpacked_size > options_.limits.max_entry_unpacked_bytes) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "entry unpacked size exceeds DecodeLimits"));
    }
    if (entry.split_before || entry.split_after) {
        return std::unexpected(make_error(ErrorCode::MissingVolume, "archive entry is incomplete (missing volume)"));
    }

    std::optional<Rar5DerivedKeys> keys;
    std::unique_ptr<PackedInput> input;
    SliceReader slice_reader(volumes, meta.slices);

    if (entry.is_encrypted) {
        if (!meta.encrypt.has_value()) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "encrypted entry missing encryption metadata"));
        }
        auto k = resolve_keys(*meta.encrypt);
        if (!k) return std::unexpected(k.error());
        keys = *k;
        input = std::make_unique<Aes256PackedInput>(slice_reader, *crypto_, keys->aes_key, meta.encrypt->iv);
    } else {
        input = std::make_unique<PlainPackedInput>(slice_reader);
    }

    ChecksumAccumulator check;
    if (options.verify_checksum) {
        check.init(*crypto_, entry);
    }

    auto on_output = [&](std::span<const std::byte> chunk) -> VoidResult {
        if (is_cancelled(external_cancel) || is_cancelled(options.cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        if (charge_budget && !budget.reserve(static_cast<std::uint64_t>(chunk.size()))) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "total decoded bytes exceed DecodeLimits::max_total_unpacked_bytes"));
        }
        if (options.verify_checksum) {
            check.update(chunk);
        }
        if (sink != nullptr && !chunk.empty()) {
            return sink->write(chunk);
        }
        return {};
    };

    VoidResult dec_res;
    if (entry.method == 0u) {
        dec_res = Rar5Decoder::copy_stored(*input, entry.unpacked_size, options, on_output);
    } else {
        dec_res = decoder.decode_file(
            *input,
            entry.unpacked_size,
            entry.size_unknown,
            entry.dictionary_size,
            meta.effective_algo,
            entry.is_solid,
            options_.limits,
            options,
            on_output);
    }

    if (!dec_res) {
        return std::unexpected(map_encrypted_decode_error(
            meta.encrypt ? &*meta.encrypt : nullptr, std::move(dec_res.error())));
    }

    if (options.verify_checksum &&
        !check.verify(entry, meta.encrypt ? &*meta.encrypt : nullptr, keys ? &*keys : nullptr)) {
        return std::unexpected(map_encrypted_decode_error(
            meta.encrypt ? &*meta.encrypt : nullptr,
            make_error(ErrorCode::ChecksumMismatch, "checksum mismatch for entry: " + entry.name)));
    }

    return {};
}

VoidResult Rar5Reader::extract_entry(
    std::size_t index,
    Sink& sink,
    const ExtractOptions& options) {
    std::uint64_t total_decoded = 0;
    const DecodedBudget budget{&total_decoded, nullptr, options_.limits.max_total_unpacked_bytes};
    return extract_entry_internal(volumes_, index, sink, options, budget);
}

VoidResult Rar5Reader::extract_entry_internal(
    VolumeSet& volumes,
    std::size_t index,
    Sink& sink,
    const ExtractOptions& options,
    const DecodedBudget& budget,
    const std::atomic<bool>* external_cancel,
    bool charge_predecessors) const {
    if (index >= entries_.size()) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "entry index out of range"));
    }
    if (entries_[index].is_directory || entries_[index].is_link) {
        return {};
    }
    if (meta_[index].is_file_copy) {
        Rar5Decoder unused_decoder;
        return decode_single_member(
            volumes, index, unused_decoder, &sink, options, budget, external_cancel, /*charge_budget=*/true);
    }

    const std::size_t start = solid_chain_start(index);
    Rar5Decoder decoder;
    decoder.set_group_output_hint(solid_chain_output_size(start, index));

    for (std::size_t i = start; i <= index; ++i) {
        if (is_cancelled(external_cancel) || is_cancelled(options.cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        if (entries_[i].is_directory || entries_[i].is_link) {
            continue;
        }
        Sink* target = (i == index) ? &sink : nullptr;
        const bool charge_this = (i == index) || charge_predecessors;
        // Skip checksum verification on skipped solid predecessors unless desired? Keep verifying to catch corruption early.
        if (auto r = decode_single_member(
                volumes, i, decoder, target, options, budget, external_cancel, charge_this);
            !r) {
            return r;
        }
    }
    return {};
}

VoidResult Rar5Reader::extract_stream(
    const Archive::BeginCallback& on_begin,
    const Archive::EndCallback& on_end,
    const ExtractOptions& options) {
    // Determine which entries the caller wants so we never decode trailing unwanted solid members.
    const std::size_t n = entries_.size();
    Rar5Decoder decoder;
    std::uint64_t total_decoded = 0;
    const DecodedBudget budget{&total_decoded, nullptr, options_.limits.max_total_unpacked_bytes};

    // Pre-count valid file-copy (-oi) targets so small targets can be cached within a bounded
    // memory budget instead of re-decoding the same solid chain O(N) times.
    std::unordered_map<std::size_t, std::size_t> remaining_copy_refs;
    std::unordered_map<std::size_t, std::size_t> copy_targets;
    for (std::size_t k = 0; k < n; ++k) {
        if (!meta_[k].is_file_copy) {
            continue;
        }
        if (auto target_res = resolve_file_copy_target(k); target_res.has_value()) {
            copy_targets.emplace(k, *target_res);
            ++remaining_copy_refs[*target_res];
        }
    }

    struct CachedTarget {
        std::unique_ptr<BoundedBufferSink> buf;
        std::size_t reserved_bytes = 0;
    };
    std::unordered_map<std::size_t, CachedTarget> copy_cache;
    std::size_t cache_used_bytes = 0;

    auto can_cache_target = [&](std::size_t target_idx, std::size_t min_refs) -> bool {
        const auto ref_it = remaining_copy_refs.find(target_idx);
        if (ref_it == remaining_copy_refs.end() || ref_it->second < min_refs) {
            return false;
        }
        if (copy_cache.contains(target_idx)) {
            return false;
        }
        const EntryInfo& te = entries_[target_idx];
        if (te.is_directory || te.is_link || meta_[target_idx].is_file_copy ||
            te.size_unknown || te.split_before || te.split_after) {
            return false;
        }
        if (te.unpacked_size > static_cast<std::uint64_t>(kSmallCopyBufferLimit)) {
            return false;
        }
        const auto sz = static_cast<std::size_t>(te.unpacked_size);
        return sz <= kStreamCopyTotalCacheLimit - cache_used_bytes;
    };

    auto insert_cached_target = [&](std::size_t target_idx, std::unique_ptr<BoundedBufferSink> buf) {
        const std::size_t sz = buf->data().size();
        if (sz <= kStreamCopyTotalCacheLimit - cache_used_bytes) {
            cache_used_bytes += sz;
            copy_cache.emplace(target_idx, CachedTarget{std::move(buf), sz});
        }
    };

    auto release_copy_ref = [&](std::size_t target_idx) {
        const auto ref_it = remaining_copy_refs.find(target_idx);
        if (ref_it == remaining_copy_refs.end()) {
            return;
        }
        if (ref_it->second > 0u) {
            --ref_it->second;
        }
        if (ref_it->second == 0u) {
            const auto cit = copy_cache.find(target_idx);
            if (cit != copy_cache.end()) {
                cache_used_bytes -= cit->second.reserved_bytes;
                copy_cache.erase(cit);
            }
            remaining_copy_refs.erase(ref_it);
        }
    };

    auto emit_cached_to_sink = [&](std::span<const std::byte> payload, Sink& dst) -> VoidResult {
        std::size_t off = 0u;
        while (off < payload.size()) {
            if (is_cancelled(options.cancel_flag)) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }
            const std::size_t take = std::min(kSmallCopyWriteChunk, payload.size() - off);
            if (!budget.reserve(static_cast<std::uint64_t>(take))) {
                return std::unexpected(make_error(
                    ErrorCode::LimitExceeded,
                    "total decoded bytes exceed DecodeLimits::max_total_unpacked_bytes"));
            }
            if (auto wr = dst.write(payload.subspan(off, take)); !wr) {
                return wr;
            }
            off += take;
        }
        return {};
    };

    std::size_t i = 0;
    while (i < n) {
        // Identify the full solid chain [chain_start, chain_end).
        const std::size_t chain_start = i;
        std::size_t chain_end = i + 1;
        while (chain_end < n && entries_[chain_end].is_solid) {
            ++chain_end;
        }

        decoder.set_group_output_hint(solid_chain_output_size(chain_start, chain_end - 1));
        for (std::size_t j = chain_start; j < chain_end; ++j) {
            if (is_cancelled(options.cancel_flag)) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }
            const EntryInfo& e = entries_[j];
            Sink* sink = nullptr;
            if (on_begin) {
                auto begin_res = on_begin(j, e);
                if (!begin_res) return std::unexpected(begin_res.error());
                sink = *begin_res;
            }
            if (e.is_directory || e.is_link) {
                if (on_end) {
                    if (auto er = on_end(j, e); !er) return er;
                }
                continue;
            }

            const bool has_solid_follower = (j + 1 < chain_end);
            if (sink == nullptr && !has_solid_follower) {
                if (meta_[j].is_file_copy) {
                    if (const auto tid_it = copy_targets.find(j); tid_it != copy_targets.end()) {
                        release_copy_ref(tid_it->second);
                    }
                }
                continue;
            }

            if (meta_[j].is_file_copy) {
                auto target_res = resolve_file_copy_target(j);
                if (!target_res) {
                    return std::unexpected(target_res.error());
                }
                const std::size_t target_idx = *target_res;
                if (sink == nullptr) {
                    release_copy_ref(target_idx);
                    continue;
                }

                if (const auto cit = copy_cache.find(target_idx); cit != copy_cache.end()) {
                    if (auto er = emit_cached_to_sink(cit->second.buf->data(), *sink); !er) {
                        return er;
                    }
                    release_copy_ref(target_idx);
                    if (on_end) {
                        if (auto er = on_end(j, e); !er) return er;
                    }
                    continue;
                }

                // Cache miss: decode the target's solid chain once up to target_idx, opportunistically
                // caching any small referenced members encountered along the way without double-charging
                // predecessors against max_total_unpacked_bytes.
                const std::size_t t_start = solid_chain_start(target_idx);
                Rar5Decoder copy_decoder;
                copy_decoder.set_group_output_hint(solid_chain_output_size(t_start, target_idx));
                for (std::size_t m_idx = t_start; m_idx <= target_idx; ++m_idx) {
                    if (is_cancelled(options.cancel_flag)) {
                        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                    }
                    const EntryInfo& m_entry = entries_[m_idx];
                    if (m_entry.is_directory || m_entry.is_link || meta_[m_idx].is_file_copy) {
                        continue;
                    }
                    const bool is_target = (m_idx == target_idx);
                    const bool want_cache = can_cache_target(m_idx, is_target ? 2u : 1u);
                    if (want_cache) {
                        auto cache_buf = std::make_unique<BoundedBufferSink>(
                            static_cast<std::size_t>(m_entry.unpacked_size), m_entry.is_encrypted);
                        TeeSink tee(is_target ? sink : nullptr, cache_buf.get());
                        if (auto dr = decode_single_member(
                                volumes_, m_idx, copy_decoder, &tee, options, budget,
                                /*external_cancel=*/nullptr, /*charge_budget=*/is_target);
                            !dr) {
                            return dr;
                        }
                        insert_cached_target(m_idx, std::move(cache_buf));
                    } else {
                        if (auto dr = decode_single_member(
                                volumes_, m_idx, copy_decoder, is_target ? sink : nullptr, options, budget,
                                /*external_cancel=*/nullptr, /*charge_budget=*/is_target);
                            !dr) {
                            return dr;
                        }
                    }
                }
                release_copy_ref(target_idx);
                if (on_end) {
                    if (auto er = on_end(j, e); !er) return er;
                }
                continue;
            }

            if (can_cache_target(j, 1u)) {
                auto cache_buf = std::make_unique<BoundedBufferSink>(
                    static_cast<std::size_t>(e.unpacked_size), e.is_encrypted);
                TeeSink tee(sink, cache_buf.get());
                if (auto r = decode_single_member(volumes_, j, decoder, &tee, options, budget); !r) {
                    return r;
                }
                insert_cached_target(j, std::move(cache_buf));
            } else {
                if (auto r = decode_single_member(volumes_, j, decoder, sink, options, budget); !r) {
                    return r;
                }
            }
            if (sink != nullptr && on_end) {
                if (auto er = on_end(j, e); !er) return er;
            }
        }
        i = chain_end;
    }

    return {};
}

VoidResult Rar5Reader::extract_parallel(
    const ParallelBeginCallback& on_begin,
    const ExtractOptions& options) {
    return extract_parallel(on_begin, options, {});
}

VoidResult Rar5Reader::extract_parallel(
    const ParallelBeginCallback& on_begin,
    const ExtractOptions& options,
    const OpenExtractedTargetCallback& open_extracted_target) {
    const std::atomic<bool>* external_cancel = options.cancel_flag;
    if (is_cancelled(external_cancel)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }

    const std::size_t n = entries_.size();
    std::vector<SolidChainTask> phase1_tasks;
    std::vector<std::size_t> file_copy_tasks;

    std::size_t i = 0;
    while (i < n) {
        const std::size_t chain_start = i;
        std::size_t chain_end = i + 1u;
        while (chain_end < n && entries_[chain_end].is_solid) {
            ++chain_end;
        }
        bool has_lz_file = false;
        for (std::size_t j = chain_start; j < chain_end; ++j) {
            if (entries_[j].is_directory || entries_[j].is_link) {
                continue;
            }
            if (meta_[j].is_file_copy) {
                file_copy_tasks.push_back(j);
                continue;
            }
            has_lz_file = true;
        }
        if (has_lz_file) {
            phase1_tasks.push_back(SolidChainTask{chain_start, chain_end});
        }
        i = chain_end;
    }

    if (phase1_tasks.empty() && file_copy_tasks.empty()) {
        return {};
    }

    // Build copy target index once on the calling thread, validate every file-copy redirect upfront
    // (rejecting missing/forward/-oi -> -oi targets even when sink == nullptr), and group copies by
    // target's solid_chain_start so each solid chain is decoded once instead of O(N^2).
    std::vector<FileCopyChainGroup> file_copy_groups;
    if (!file_copy_tasks.empty()) {
        ensure_copy_target_index();
        std::unordered_map<std::size_t, std::vector<std::pair<std::size_t, std::size_t>>> by_chain;
        for (const std::size_t copy_idx : file_copy_tasks) {
            auto target_res = resolve_file_copy_target(copy_idx);
            if (!target_res) {
                return std::unexpected(target_res.error());
            }
            const std::size_t target_idx = *target_res;
            const std::size_t chain_start = solid_chain_start(target_idx);
            by_chain[chain_start].emplace_back(target_idx, copy_idx);
        }
        file_copy_groups.reserve(by_chain.size());
        for (auto& [chain_start, items] : by_chain) {
            std::sort(items.begin(), items.end());
            FileCopyChainGroup group;
            group.chain_start = chain_start;
            for (const auto& [target_idx, copy_idx] : items) {
                if (group.targets.empty() || group.targets.back().target_idx != target_idx) {
                    group.targets.push_back(FileCopyTargetGroup{target_idx, {copy_idx}});
                } else {
                    group.targets.back().copy_indices.push_back(copy_idx);
                }
            }
            group.max_target_idx = group.targets.back().target_idx;
            file_copy_groups.push_back(std::move(group));
        }
        std::sort(
            file_copy_groups.begin(),
            file_copy_groups.end(),
            [](const FileCopyChainGroup& a, const FileCopyChainGroup& b) {
                return a.chain_start < b.chain_start;
            });
    }

    const std::uint32_t workers = resolve_worker_threads(options.threads);
    const std::size_t per_worker_open_vols = worker_max_open_volumes(workers);
    const std::uint64_t max_total = options_.limits.max_total_unpacked_bytes;

    // Pre-warm KDF cache & reject bad passwords before spawning workers (avoids KDF thundering herd
    // and prevents empty encrypted files from committing before a sibling reports WrongPassword).
    if (workers > 1u && (phase1_tasks.size() + file_copy_tasks.size()) > 1u && needs_password()) {
        if (auto pv = verify_password(external_cancel); !pv) {
            return pv;
        }
    }

    std::atomic<bool> stop_flag{false};
    std::mutex err_mu;
    std::optional<Error> first_error;
    std::atomic<std::uint64_t> atomic_budget{0u};
    std::uint64_t seq_budget = 0u;
    std::shared_ptr<std::mutex> stream_mutex;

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
                         Rar5Decoder& decoder,
                         std::size_t task_idx,
                         const ExtractOptions& run_opts,
                         const DecodedBudget& budget) -> VoidResult {
        const SolidChainTask& task = phase1_tasks[task_idx];
        std::uint64_t hint = 0u;
        for (std::size_t k = task.start; k < task.end; ++k) {
            if (entries_[k].is_directory || entries_[k].is_link || meta_[k].is_file_copy) {
                continue;
            }
            if (entries_[k].size_unknown ||
                hint > std::numeric_limits<std::uint64_t>::max() - entries_[k].unpacked_size) {
                hint = std::numeric_limits<std::uint64_t>::max();
                break;
            }
            hint += entries_[k].unpacked_size;
        }
        decoder.set_group_output_hint(hint);

        for (std::size_t j = task.start; j < task.end; ++j) {
            if (entries_[j].is_directory || entries_[j].is_link || meta_[j].is_file_copy) {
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

            bool has_lz_follower = false;
            for (std::size_t k = j + 1u; k < task.end; ++k) {
                if (!entries_[k].is_directory && !entries_[k].is_link && !meta_[k].is_file_copy) {
                    has_lz_follower = true;
                    break;
                }
            }

            Sink* sink = guard.lease.has_value() ? guard.lease->sink.get() : nullptr;
            if (sink == nullptr && !has_lz_follower) {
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

            if (auto dr = decode_single_member(vols, j, decoder, sink, run_opts, budget, external_cancel); !dr) {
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

    auto run_file_copy_group = [&](VolumeSet& vols,
                                   Rar5Decoder& decoder,
                                   std::size_t group_idx,
                                   const ExtractOptions& run_opts,
                                   const DecodedBudget& budget) -> VoidResult {
        const FileCopyChainGroup& group = file_copy_groups[group_idx];

        class FanOutSink final : public Sink {
        public:
            FanOutSink(
                std::vector<Sink*> sinks,
                const DecodedBudget& sink_budget,
                const std::atomic<bool>* ext_cancel,
                const std::atomic<bool>* run_cancel)
                : sinks_(std::move(sinks)),
                  budget_(sink_budget),
                  ext_cancel_(ext_cancel),
                  run_cancel_(run_cancel) {}

            VoidResult write(std::span<const std::byte> data) override {
                if (data.empty()) {
                    return {};
                }
                // First copy is reserved by decode_single_member's on_output; reserve the rest here.
                for (std::size_t k = 1u; k < sinks_.size(); ++k) {
                    if (is_cancelled(ext_cancel_) || is_cancelled(run_cancel_)) {
                        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                    }
                    if (!budget_.reserve(static_cast<std::uint64_t>(data.size()))) {
                        return std::unexpected(make_error(
                            ErrorCode::LimitExceeded,
                            "total decoded bytes exceed DecodeLimits::max_total_unpacked_bytes"));
                    }
                }
                for (Sink* s : sinks_) {
                    if (is_cancelled(ext_cancel_) || is_cancelled(run_cancel_)) {
                        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                    }
                    if (auto wr = s->write(data); !wr) {
                        return wr;
                    }
                }
                return {};
            }

        private:
            std::vector<Sink*> sinks_;
            DecodedBudget budget_;
            const std::atomic<bool>* ext_cancel_ = nullptr;
            const std::atomic<bool>* run_cancel_ = nullptr;
        };

        struct TargetState {
            const FileCopyTargetGroup* target = nullptr;
            std::size_t next_copy = 0u;
        };
        std::vector<TargetState> states;
        states.reserve(group.targets.size());
        for (const auto& t : group.targets) {
            states.push_back(TargetState{&t, 0u});
        }

        auto try_copy_from_extracted = [&](const FileCopyTargetGroup& target) -> Result<bool> {
            if (!open_extracted_target) {
                return false;
            }
            const EntryInfo& target_entry = entries_[target.target_idx];
            const EntryMeta& target_meta = meta_[target.target_idx];
            auto stream_res = open_extracted_target(target.target_idx, target_entry);
            if (!stream_res) {
                return std::unexpected(stream_res.error());
            }
            if (!*stream_res) {
                return false;
            }
            std::unique_ptr<SeekableStream> src = std::move(*stream_res);
            auto size_res = src->size();
            if (!size_res) {
                return std::unexpected(size_res.error());
            }
            if (!target_entry.size_unknown && *size_res != target_entry.unpacked_size) {
                return std::unexpected(make_error(
                    ErrorCode::CorruptData,
                    "extracted target file size mismatch: " + target_entry.name));
            }

            std::optional<Rar5DerivedKeys> keys;
            if (run_opts.verify_checksum && target_entry.is_encrypted &&
                target_meta.encrypt.has_value() && target_meta.encrypt->tweaked_checksums) {
                auto k = resolve_keys(*target_meta.encrypt);
                if (!k) {
                    return std::unexpected(k.error());
                }
                keys = *k;
            }

            const std::size_t buf_cap =
                (!target_entry.size_unknown && target_entry.unpacked_size > 0u)
                    ? static_cast<std::size_t>(std::min<std::uint64_t>(
                          target_entry.unpacked_size, static_cast<std::uint64_t>(kSmallCopyWriteChunk)))
                    : kSmallCopyWriteChunk;
            std::vector<std::byte> io_buf(buf_cap);
            struct WipeGuard {
                std::vector<std::byte>& buf;
                bool wipe = false;
                ~WipeGuard() noexcept {
                    if (wipe && !buf.empty()) {
                        secure_zero(buf.data(), buf.size());
                    }
                }
            } wipe_guard{io_buf, target_entry.is_encrypted};

            for (const std::size_t copy_idx : target.copy_indices) {
                if (check_cancel()) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                LeaseGuard guard;
                if (on_begin) {
                    auto begin_res = on_begin(copy_idx, entries_[copy_idx]);
                    if (!begin_res) {
                        return std::unexpected(begin_res.error());
                    }
                    guard.lease = std::move(*begin_res);
                }
                if (check_cancel()) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                if (!guard.lease.has_value()) {
                    continue;
                }
                Sink* sink = guard.lease->sink.get();
                if (sink != nullptr) {
                    if (auto sr = src->seek(0u); !sr) {
                        return std::unexpected(sr.error());
                    }
                    ChecksumAccumulator check;
                    if (run_opts.verify_checksum) {
                        check.init(*crypto_, target_entry);
                    }
                    std::uint64_t total_read = 0u;
                    while (true) {
                        if (check_cancel()) {
                            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                        }
                        auto got = src->read(io_buf);
                        if (!got) {
                            return std::unexpected(got.error());
                        }
                        if (*got == 0u) {
                            break;
                        }
                        const auto chunk_len = static_cast<std::uint64_t>(*got);
                        if (total_read > std::numeric_limits<std::uint64_t>::max() - chunk_len) {
                            return std::unexpected(make_error(
                                ErrorCode::CorruptData,
                                "extracted target file size overflow: " + target_entry.name));
                        }
                        total_read += chunk_len;
                        if (!target_entry.size_unknown && total_read > target_entry.unpacked_size) {
                            return std::unexpected(make_error(
                                ErrorCode::CorruptData,
                                "extracted target file grew during copy: " + target_entry.name));
                        }
                        if (!budget.reserve(chunk_len)) {
                            return std::unexpected(make_error(
                                ErrorCode::LimitExceeded,
                                "total decoded bytes exceed DecodeLimits::max_total_unpacked_bytes"));
                        }
                        const std::span<const std::byte> chunk(io_buf.data(), *got);
                        if (run_opts.verify_checksum) {
                            check.update(chunk);
                        }
                        if (auto wr = sink->write(chunk); !wr) {
                            return std::unexpected(wr.error());
                        }
                    }
                    if (!target_entry.size_unknown && total_read != target_entry.unpacked_size) {
                        return std::unexpected(make_error(
                            ErrorCode::CorruptData,
                            "extracted target file truncated during copy: " + target_entry.name));
                    }
                    if (run_opts.verify_checksum &&
                        !check.verify(
                            target_entry,
                            target_meta.encrypt ? &*target_meta.encrypt : nullptr,
                            keys ? &*keys : nullptr)) {
                        return std::unexpected(map_encrypted_decode_error(
                            target_meta.encrypt ? &*target_meta.encrypt : nullptr,
                            make_error(
                                ErrorCode::ChecksumMismatch,
                                "checksum mismatch while copying target: " + target_entry.name)));
                    }
                }
                if (check_cancel()) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                if (guard.lease->commit) {
                    if (auto cr = guard.lease->commit(); !cr) {
                        return std::unexpected(cr.error());
                    }
                }
                guard.committed = true;
            }
            return true;
        };

        if (open_extracted_target) {
            for (auto& st : states) {
                if (check_cancel()) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                auto reused = try_copy_from_extracted(*st.target);
                if (!reused) {
                    return std::unexpected(reused.error());
                }
                if (*reused) {
                    st.next_copy = st.target->copy_indices.size();
                }
            }
        }

        std::size_t pass = 0u;
        while (true) {
            std::size_t pass_end = 0u;
            bool any_remaining = false;
            for (const auto& st : states) {
                if (st.next_copy < st.target->copy_indices.size()) {
                    any_remaining = true;
                    pass_end = st.target->target_idx;
                }
            }
            if (!any_remaining) {
                break;
            }

            Rar5Decoder extra_decoder;
            Rar5Decoder& pass_decoder = (pass == 0u) ? decoder : extra_decoder;
            pass_decoder.set_group_output_hint(solid_chain_output_size(group.chain_start, pass_end));
            ++pass;

            std::size_t state_cursor = 0u;
            for (std::size_t idx = group.chain_start; idx <= pass_end; ++idx) {
                if (check_cancel()) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                if (entries_[idx].is_directory || entries_[idx].is_link || meta_[idx].is_file_copy) {
                    continue;
                }

                TargetState* matched = nullptr;
                while (state_cursor < states.size() && states[state_cursor].target->target_idx < idx) {
                    ++state_cursor;
                }
                if (state_cursor < states.size() && states[state_cursor].target->target_idx == idx) {
                    matched = &states[state_cursor];
                }

                if (matched == nullptr || matched->next_copy >= matched->target->copy_indices.size()) {
                    if (auto dr = decode_single_member(
                            vols, idx, pass_decoder, nullptr, run_opts, budget, external_cancel, /*charge_budget=*/false);
                        !dr) {
                        return dr;
                    }
                    continue;
                }

                const auto& copies = matched->target->copy_indices;
                const EntryInfo& target_entry = entries_[idx];
                const bool use_small_buffer =
                    !target_entry.size_unknown &&
                    target_entry.unpacked_size <= kSmallCopyBufferLimit &&
                    copies.size() > 1u;

                if (use_small_buffer) {
                    BoundedBufferSink buf_sink(kSmallCopyBufferLimit, target_entry.is_encrypted);
                    if (auto dr = decode_single_member(
                            vols, idx, pass_decoder, &buf_sink, run_opts, budget, external_cancel, /*charge_budget=*/false);
                        !dr) {
                        return dr;
                    }
                    matched->next_copy = copies.size();

                    const std::span<const std::byte> payload = buf_sink.data();
                    for (const std::size_t copy_idx : copies) {
                        if (check_cancel()) {
                            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                        }
                        LeaseGuard guard;
                        if (on_begin) {
                            auto begin_res = on_begin(copy_idx, entries_[copy_idx]);
                            if (!begin_res) {
                                return std::unexpected(begin_res.error());
                            }
                            guard.lease = std::move(*begin_res);
                        }
                        if (check_cancel()) {
                            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                        }
                        if (!guard.lease.has_value()) {
                            continue;
                        }
                        Sink* sink = guard.lease->sink.get();
                        if (sink != nullptr) {
                            std::size_t off = 0u;
                            while (off < payload.size()) {
                                if (check_cancel()) {
                                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                                }
                                const std::size_t take = std::min(kSmallCopyWriteChunk, payload.size() - off);
                                if (!budget.reserve(static_cast<std::uint64_t>(take))) {
                                    return std::unexpected(make_error(
                                        ErrorCode::LimitExceeded,
                                        "total decoded bytes exceed DecodeLimits::max_total_unpacked_bytes"));
                                }
                                if (auto wr = sink->write(payload.subspan(off, take)); !wr) {
                                    return wr;
                                }
                                off += take;
                            }
                        }
                        if (check_cancel()) {
                            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                        }
                        if (guard.lease->commit) {
                            if (auto cr = guard.lease->commit(); !cr) {
                                return cr;
                            }
                        }
                        guard.committed = true;
                    }
                } else {
                    const std::size_t batch_start = matched->next_copy;
                    const std::size_t batch_end = std::min(batch_start + kMaxFanoutBatch, copies.size());
                    matched->next_copy = batch_end;

                    std::vector<std::unique_ptr<LeaseGuard>> guards;
                    std::vector<Sink*> active_sinks;
                    guards.reserve(batch_end - batch_start);
                    active_sinks.reserve(batch_end - batch_start);

                    for (std::size_t b = batch_start; b < batch_end; ++b) {
                        if (check_cancel()) {
                            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                        }
                        const std::size_t copy_idx = copies[b];
                        auto guard = std::make_unique<LeaseGuard>();
                        if (on_begin) {
                            auto begin_res = on_begin(copy_idx, entries_[copy_idx]);
                            if (!begin_res) {
                                return std::unexpected(begin_res.error());
                            }
                            guard->lease = std::move(*begin_res);
                        }
                        if (check_cancel()) {
                            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                        }
                        if (guard->lease.has_value()) {
                            if (guard->lease->sink != nullptr) {
                                active_sinks.push_back(guard->lease->sink.get());
                            }
                            guards.push_back(std::move(guard));
                        }
                    }

                    if (active_sinks.empty()) {
                        if (idx < pass_end) {
                            if (auto dr = decode_single_member(
                                    vols, idx, pass_decoder, nullptr, run_opts, budget, external_cancel, /*charge_budget=*/false);
                                !dr) {
                                return dr;
                            }
                        }
                    } else if (active_sinks.size() == 1u) {
                        if (auto dr = decode_single_member(
                                vols, idx, pass_decoder, active_sinks[0], run_opts, budget, external_cancel, /*charge_budget=*/true);
                            !dr) {
                            return dr;
                        }
                    } else {
                        FanOutSink fanout(std::move(active_sinks), budget, external_cancel, run_opts.cancel_flag);
                        if (auto dr = decode_single_member(
                                vols, idx, pass_decoder, &fanout, run_opts, budget, external_cancel, /*charge_budget=*/true);
                            !dr) {
                            return dr;
                        }
                    }

                    if (check_cancel()) {
                        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                    }
                    for (auto& guard : guards) {
                        if (guard->lease->commit) {
                            if (auto cr = guard->lease->commit(); !cr) {
                                return cr;
                            }
                        }
                        guard->committed = true;
                    }
                }
            }
        }
        return {};
    };

    auto run_phase = [&](std::size_t task_count, auto&& exec_one) {
        if (task_count == 0u) {
            return;
        }
        if (workers <= 1u || task_count <= 1u) {
            Rar5Decoder decoder;
            const DecodedBudget budget = (workers <= 1u)
                ? DecodedBudget{&seq_budget, nullptr, max_total}
                : DecodedBudget{nullptr, &atomic_budget, max_total};
            ExtractOptions run_opts = options;
            run_opts.cancel_flag = &stop_flag;
            for (std::size_t idx = 0u; idx < task_count; ++idx) {
                if (check_cancel()) {
                    record_error(make_error(ErrorCode::Cancelled, "operation cancelled"));
                    break;
                }
                try {
                    if (auto res = exec_one(volumes_, decoder, idx, run_opts, budget); !res) {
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
            return;
        }

        if (!volumes_.is_file_backed() && !stream_mutex) {
            stream_mutex = std::make_shared<std::mutex>();
        }
        std::atomic<std::size_t> next_task{0u};
        const std::size_t thread_count = std::min<std::size_t>(workers, task_count);
        std::vector<std::thread> pool;
        pool.reserve(thread_count);
        {
            ThreadPoolGuard pool_guard{pool};
            try {
                for (std::size_t t = 0u; t < thread_count; ++t) {
                    pool.emplace_back([&]() {
                        try {
                            VolumeSet worker_vols = volumes_.clone_for_worker(stream_mutex, per_worker_open_vols);
                            Rar5Decoder decoder;
                            const DecodedBudget budget{nullptr, &atomic_budget, max_total};
                            ExtractOptions worker_opts = options;
                            worker_opts.cancel_flag = &stop_flag;
                            while (true) {
                                if (check_cancel()) {
                                    record_error(make_error(ErrorCode::Cancelled, "operation cancelled"));
                                    break;
                                }
                                const std::size_t idx = next_task.fetch_add(1u, std::memory_order_relaxed);
                                if (idx >= task_count) {
                                    break;
                                }
                                if (auto res = exec_one(worker_vols, decoder, idx, worker_opts, budget); !res) {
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
    };

    run_phase(phase1_tasks.size(), run_chain);
    if (first_error.has_value()) {
        return std::unexpected(*first_error);
    }

    run_phase(file_copy_groups.size(), run_file_copy_group);
    if (first_error.has_value()) {
        return std::unexpected(*first_error);
    }

    return {};
}

} // namespace unrarun::detail

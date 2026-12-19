// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar5/rar5_reader.hpp"

#include "crypto/blake2sp.hpp"
#include "crypto/secure_zero.hpp"
#include "format/rar5/headers.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string_view>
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
            std::size_t filled = 0;
            while (filled < buf_.size()) {
                auto got = reader_.read(std::span<std::byte>(buf_.data() + filled, buf_.size() - filled));
                if (!got) return std::unexpected(got.error());
                if (*got == 0) break;
                filled += *got;
                if ((filled % 16u) == 0u && filled >= 4096u) {
                    break;
                }
            }
            const std::size_t whole = filled - (filled % 16u);
            if (whole == 0) {
                return std::size_t{0};
            }
            crypto_->aes256_cbc_decrypt_inplace(
                key_,
                iv_,
                std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(buf_.data()), whole));
            pos_ = 0;
            len_ = whole;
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
                        prev.is_encrypted != parsed->info.is_encrypted) {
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

VoidResult Rar5Reader::verify_password() const {
    if (header_encrypt_.has_value()) {
        auto k = resolve_keys(*header_encrypt_);
        if (!k) return std::unexpected(k.error());
    }
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        if (entries_[i].is_encrypted && meta_[i].encrypt.has_value()) {
            auto k = resolve_keys(*meta_[i].encrypt);
            if (!k) return std::unexpected(k.error());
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

VoidResult Rar5Reader::decode_single_member(
    std::size_t index,
    Rar5Decoder& decoder,
    Sink* sink,
    const ExtractOptions& options,
    std::uint64_t* total_decoded_budget) {
    const EntryInfo& entry = entries_[index];
    const EntryMeta& meta = meta_[index];

    if (entry.is_directory || entry.is_link) {
        return {};
    }
    if (meta.is_file_copy) {
        if (options.cancel_flag != nullptr && options.cancel_flag->load(std::memory_order_relaxed)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        if (!entry.redirect_target.has_value()) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "file-copy entry missing target name"));
        }
        ensure_copy_target_index();
        const std::string wanted_target = normalize_slashes(*entry.redirect_target);
        const auto it = copy_target_index_.find(wanted_target);
        if (it == copy_target_index_.end() || it->second >= index) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "file-copy target not found in archive: " + *entry.redirect_target));
        }
        if (sink == nullptr) {
            return {};
        }
        return extract_entry_internal(it->second, *sink, options, total_decoded_budget);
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
    SliceReader slice_reader(volumes_, meta.slices);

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
        if (total_decoded_budget != nullptr && options_.limits.max_total_unpacked_bytes > 0) {
            const std::uint64_t limit = options_.limits.max_total_unpacked_bytes;
            const std::uint64_t n = static_cast<std::uint64_t>(chunk.size());
            if (n > limit || *total_decoded_budget > limit - n) {
                return std::unexpected(make_error(
                    ErrorCode::LimitExceeded,
                    "total decoded bytes exceed DecodeLimits::max_total_unpacked_bytes"));
            }
            *total_decoded_budget += n;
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
    return extract_entry_internal(
        index,
        sink,
        options,
        options_.limits.max_total_unpacked_bytes > 0 ? &total_decoded : nullptr);
}

VoidResult Rar5Reader::extract_entry_internal(
    std::size_t index,
    Sink& sink,
    const ExtractOptions& options,
    std::uint64_t* total_decoded_budget) {
    if (index >= entries_.size()) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "entry index out of range"));
    }
    if (entries_[index].is_directory || entries_[index].is_link) {
        return {};
    }
    if (meta_[index].is_file_copy) {
        Rar5Decoder unused_decoder;
        return decode_single_member(index, unused_decoder, &sink, options, total_decoded_budget);
    }

    const std::size_t start = solid_chain_start(index);
    Rar5Decoder decoder;
    decoder.set_group_output_hint(solid_chain_output_size(start, index));

    for (std::size_t i = start; i <= index; ++i) {
        if (options.cancel_flag != nullptr && options.cancel_flag->load(std::memory_order_relaxed)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }
        if (entries_[i].is_directory || entries_[i].is_link) {
            continue;
        }
        Sink* target = (i == index) ? &sink : nullptr;
        // Skip checksum verification on skipped solid predecessors unless desired? Keep verifying to catch corruption early.
        if (auto r = decode_single_member(i, decoder, target, options, total_decoded_budget); !r) {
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
    std::uint64_t* decoded_budget =
        options_.limits.max_total_unpacked_bytes > 0 ? &total_decoded : nullptr;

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
            if (options.cancel_flag != nullptr && options.cancel_flag->load(std::memory_order_relaxed)) {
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
                continue;
            }

            if (auto r = decode_single_member(j, decoder, sink, options, decoded_budget); !r) {
                return r;
            }
            if (sink != nullptr && on_end) {
                if (auto er = on_end(j, e); !er) return er;
            }
        }
        i = chain_end;
    }

    return {};
}

} // namespace unrarun::detail

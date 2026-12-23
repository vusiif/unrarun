// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto/crypto_backend.hpp"
#include "crypto/rar5_crypto.hpp"
#include "format/format_reader.hpp"
#include "format/rar5/decoder.hpp"
#include "io/volume_set.hpp"

#include <unrarun/options.hpp>

#include <atomic>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace unrarun::detail {

class Rar5Reader final : public FormatReader {
public:
    [[nodiscard]] static Result<std::unique_ptr<Rar5Reader>> open_file(
        const std::filesystem::path& path,
        std::uint64_t signature_offset,
        const OpenOptions& options,
        const CryptoBackend& crypto = default_crypto_backend());

    [[nodiscard]] static Result<std::unique_ptr<Rar5Reader>> open_file(
        const std::filesystem::path& path,
        std::unique_ptr<FileStream> initial_stream,
        std::uint64_t signature_offset,
        const OpenOptions& options,
        const CryptoBackend& crypto = default_crypto_backend());

    [[nodiscard]] static Result<std::unique_ptr<Rar5Reader>> open_stream(
        std::shared_ptr<SeekableStream> stream,
        std::uint64_t signature_offset,
        const OpenOptions& options,
        const CryptoBackend& crypto = default_crypto_backend());

    [[nodiscard]] ArchiveFormat format() const noexcept override { return ArchiveFormat::Rar5; }
    [[nodiscard]] std::span<const EntryInfo> entries() const noexcept override { return entries_; }
    [[nodiscard]] std::size_t volume_count() const noexcept override { return volumes_.volume_count(); }
    [[nodiscard]] bool is_solid() const noexcept override { return is_solid_; }
    [[nodiscard]] bool is_multi_volume() const noexcept override { return is_multi_volume_; }
    [[nodiscard]] bool has_encrypted_headers() const noexcept override { return has_encrypted_headers_; }
    [[nodiscard]] bool needs_password() const noexcept override;
    [[nodiscard]] const DecodeLimits& limits() const noexcept override { return options_.limits; }
    [[nodiscard]] VoidResult verify_password(
        const std::atomic<bool>* cancel_flag = nullptr) const override;

    [[nodiscard]] VoidResult extract_entry(
        std::size_t index,
        Sink& sink,
        const ExtractOptions& options) override;

    [[nodiscard]] VoidResult extract_stream(
        const Archive::BeginCallback& on_begin,
        const Archive::EndCallback& on_end,
        const ExtractOptions& options) override;

    [[nodiscard]] VoidResult extract_parallel(
        const ParallelBeginCallback& on_begin,
        const ExtractOptions& options) override;

    [[nodiscard]] VoidResult extract_parallel(
        const ParallelBeginCallback& on_begin,
        const ExtractOptions& options,
        const OpenExtractedTargetCallback& open_extracted_target) override;

private:
    struct DecodedBudget {
        std::uint64_t* seq = nullptr;
        std::atomic<std::uint64_t>* atomic = nullptr;
        std::uint64_t limit = 0;

        [[nodiscard]] bool reserve(std::uint64_t bytes) const noexcept {
            if (limit == 0u) {
                return true;
            }
            if (atomic != nullptr) {
                std::uint64_t cur = atomic->load(std::memory_order_relaxed);
                while (true) {
                    if (bytes > limit || cur > limit - bytes) {
                        return false;
                    }
                    if (atomic->compare_exchange_weak(
                            cur, cur + bytes, std::memory_order_relaxed, std::memory_order_relaxed)) {
                        return true;
                    }
                }
            }
            if (seq != nullptr) {
                if (bytes > limit || *seq > limit - bytes) {
                    return false;
                }
                *seq += bytes;
            }
            return true;
        }
    };

    struct EntryMeta {
        std::vector<DataSlice> slices;
        std::optional<Rar5EncryptParams> encrypt;
        std::uint8_t effective_algo = 0;
        bool is_file_copy = false;
    };

    Rar5Reader(VolumeSet volumes, const OpenOptions& options, const CryptoBackend& crypto);

    [[nodiscard]] Result<bool> scan_volume(std::uint32_t vol_idx, std::uint64_t sig_offset);
    [[nodiscard]] Result<Rar5DerivedKeys> resolve_keys(const Rar5EncryptParams& params) const;
    [[nodiscard]] std::size_t solid_chain_start(std::size_t index) const noexcept;
    [[nodiscard]] std::uint64_t solid_chain_output_size(std::size_t start_idx, std::size_t end_inclusive) const noexcept;
    [[nodiscard]] Result<std::size_t> resolve_file_copy_target(std::size_t index) const;
    [[nodiscard]] VoidResult extract_entry_internal(
        VolumeSet& volumes,
        std::size_t index,
        Sink& sink,
        const ExtractOptions& options,
        const DecodedBudget& budget,
        const std::atomic<bool>* external_cancel = nullptr,
        bool charge_predecessors = true) const;
    void ensure_copy_target_index() const;
    [[nodiscard]] VoidResult decode_single_member(
        VolumeSet& volumes,
        std::size_t index,
        Rar5Decoder& decoder,
        Sink* sink,
        const ExtractOptions& options,
        const DecodedBudget& budget,
        const std::atomic<bool>* external_cancel = nullptr,
        bool charge_budget = true) const;

    VolumeSet volumes_;
    OpenOptions options_;
    const CryptoBackend* crypto_ = nullptr;
    mutable Rar5KdfCache kdf_cache_;

    std::vector<EntryInfo> entries_;
    std::vector<EntryMeta> meta_;
    std::size_t total_slices_ = 0;
    mutable bool copy_target_index_ready_ = false;
    mutable std::unordered_map<std::string, std::size_t> copy_target_index_;
    bool is_solid_ = false;
    bool is_multi_volume_ = false;
    bool has_encrypted_headers_ = false;
    std::optional<Rar5EncryptParams> header_encrypt_;
};

} // namespace unrarun::detail

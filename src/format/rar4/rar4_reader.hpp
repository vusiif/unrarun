// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto/crypto_backend.hpp"
#include "crypto/rar4_crypto.hpp"
#include "format/format_reader.hpp"
#include "format/rar4/headers.hpp"
#include "io/volume_set.hpp"

#include <unrarun/options.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <vector>

namespace unrarun::detail {

class Rar4Reader final : public FormatReader {
public:
    [[nodiscard]] static Result<std::unique_ptr<Rar4Reader>> open_file(
        const std::filesystem::path& path,
        std::uint64_t signature_offset,
        const OpenOptions& options,
        const CryptoBackend& crypto = default_crypto_backend());

    [[nodiscard]] static Result<std::unique_ptr<Rar4Reader>> open_file(
        const std::filesystem::path& path,
        std::unique_ptr<FileStream> initial_stream,
        std::uint64_t signature_offset,
        const OpenOptions& options,
        const CryptoBackend& crypto = default_crypto_backend());

    [[nodiscard]] static Result<std::unique_ptr<Rar4Reader>> open_stream(
        std::shared_ptr<SeekableStream> stream,
        std::uint64_t signature_offset,
        const OpenOptions& options,
        const CryptoBackend& crypto = default_crypto_backend());

    [[nodiscard]] ArchiveFormat format() const noexcept override { return ArchiveFormat::Rar4; }
    [[nodiscard]] std::span<const EntryInfo> entries() const noexcept override { return entries_; }
    [[nodiscard]] std::size_t volume_count() const noexcept override { return volumes_.volume_count(); }
    [[nodiscard]] bool is_solid() const noexcept override { return is_solid_; }
    [[nodiscard]] bool is_multi_volume() const noexcept override { return is_multi_volume_; }
    [[nodiscard]] bool has_encrypted_headers() const noexcept override { return has_encrypted_headers_; }
    [[nodiscard]] bool needs_password() const noexcept override;
    [[nodiscard]] const DecodeLimits& limits() const noexcept override { return options_.limits; }
    [[nodiscard]] VoidResult verify_password() const override;

    [[nodiscard]] VoidResult extract_entry(
        std::size_t index,
        Sink& sink,
        const ExtractOptions& options) override;

    [[nodiscard]] VoidResult extract_stream(
        const Archive::BeginCallback& on_begin,
        const Archive::EndCallback& on_end,
        const ExtractOptions& options) override;

private:
    struct SliceMeta {
        DataSlice slice{};
        std::optional<std::array<std::uint8_t, rar4::kSaltSize>> salt;
    };

    struct EntryMeta {
        std::vector<SliceMeta> slices;
        std::uint8_t unpack_version = 0;
    };

    struct RawBlock {
        std::vector<std::uint8_t> head;
        rar4::RawBlockHeader header{};
        std::uint64_t bytes_consumed = 0;
    };

    struct DecoderBundle;

    Rar4Reader(VolumeSet volumes, const OpenOptions& options, const CryptoBackend& crypto);

    [[nodiscard]] Result<std::optional<RawBlock>> read_block(
        SeekableStream& stream,
        bool header_crypt,
        std::uint64_t file_size,
        std::uint64_t pos);

    [[nodiscard]] Result<bool> scan_volume(std::uint32_t vol_idx, std::uint64_t sig_offset);
    void chain_stored_members() noexcept;

    [[nodiscard]] Result<Rar4DerivedKeys> resolve_keys(
        std::span<const std::uint8_t, rar4::kSaltSize> salt) const;

    [[nodiscard]] std::size_t solid_chain_start(std::size_t index) const noexcept;

    [[nodiscard]] VoidResult decode_single_member(
        std::size_t index,
        DecoderBundle& decoders,
        Sink* sink,
        const ExtractOptions& options,
        std::uint64_t* total_decoded_budget) const;

    mutable VolumeSet volumes_;
    OpenOptions options_;
    const CryptoBackend* crypto_ = nullptr;
    mutable Rar4KdfCache kdf_cache_;

    std::vector<EntryInfo> entries_;
    std::vector<EntryMeta> meta_;
    std::size_t total_slices_ = 0;
    bool is_solid_ = false;
    bool is_multi_volume_ = false;
    bool has_encrypted_headers_ = false;
};

} // namespace unrarun::detail

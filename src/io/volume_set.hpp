// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>
#include <unrarun/stream.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace unrarun::detail {

inline constexpr std::array<std::byte, 8> kRar5Signature = {
    std::byte{0x52}, std::byte{0x61}, std::byte{0x72}, std::byte{0x21},
    std::byte{0x1A}, std::byte{0x07}, std::byte{0x01}, std::byte{0x00},
};

inline constexpr std::array<std::byte, 7> kRar4Signature = {
    std::byte{0x52}, std::byte{0x61}, std::byte{0x72}, std::byte{0x21},
    std::byte{0x1A}, std::byte{0x07}, std::byte{0x00},
};

enum class DetectedFormat {
    Rar5,
    Rar4,
};

struct SignatureMatch {
    DetectedFormat format = DetectedFormat::Rar5;
    std::uint64_t offset = 0;
};

/// Scans `stream` from offset 0 (up to `max_scan_bytes` when `allow_sfx` is true) for a RAR signature.
[[nodiscard]] Result<SignatureMatch> scan_rar_signature(
    SeekableStream& stream,
    bool allow_sfx,
    std::size_t max_scan_bytes);

/// Volume naming scheme for multi-volume RAR archives.
struct VolumeNaming {
    enum class Style {
        NewParts, // name.part1.rar, name.part2.rar, ...
        OldStyle, // name.rar, name.r00, name.r01, ...
    };

    Style style = Style::OldStyle;
    std::filesystem::path directory;
    std::string prefix; // For NewParts: "<stem>.part"; for OldStyle: "<stem>"
    std::string ext;    // ".rar" or ".RAR"
    std::size_t digit_width = 1;

    /// Parses a volume filename and returns the naming scheme + 0-based volume index.
    [[nodiscard]] static std::optional<std::pair<VolumeNaming, std::size_t>> parse(
        const std::filesystem::path& path);

    /// Returns the path of the 0-based volume `index`.
    [[nodiscard]] std::filesystem::path path_for(std::size_t index) const;
};

/// A contiguous byte range of packed data residing in a specific volume.
struct DataSlice {
    std::uint32_t volume_index = 0;
    std::uint64_t offset = 0;
    std::uint64_t size = 0;
};

/// Manages one or more archive volume streams (either a single caller-supplied stream or disk volumes).
class VolumeSet {
public:
    static constexpr std::size_t kMaxOpenVolumes = 16;

    explicit VolumeSet(std::shared_ptr<SeekableStream> single_stream);
    explicit VolumeSet(std::vector<std::filesystem::path> volume_paths);
    VolumeSet(std::vector<std::filesystem::path> volume_paths, std::unique_ptr<FileStream> initial_stream);

    [[nodiscard]] std::size_t volume_count() const noexcept;
    [[nodiscard]] Result<SeekableStream*> volume(std::uint32_t index);

    /// Appends another volume path lazily discovered on disk (returns its 0-based index).
    [[nodiscard]] std::uint32_t add_volume_path(std::filesystem::path path);

    /// True if backed by disk volume paths (enabling lock-free per-worker file handles).
    [[nodiscard]] bool is_file_backed() const noexcept { return !paths_.empty(); }

    /// Creates an independent VolumeSet for a worker thread.
    /// File-backed sets open independent handles per worker (lock-free) capped to `max_open_volumes`;
    /// single-stream sets share `stream_mutex` with an independent logical read cursor per worker.
    [[nodiscard]] VolumeSet clone_for_worker(
        std::shared_ptr<std::mutex> stream_mutex,
        std::size_t max_open_volumes = kMaxOpenVolumes) const;

    [[nodiscard]] std::size_t max_open_volumes() const noexcept { return max_open_volumes_; }
    [[nodiscard]] std::size_t open_volume_count() const noexcept { return open_count_; }

private:
    std::shared_ptr<SeekableStream> single_;
    std::vector<std::filesystem::path> paths_;
    std::vector<std::unique_ptr<FileStream>> open_files_;
    std::vector<std::uint64_t> last_used_;
    std::uint64_t access_seq_ = 0;
    std::size_t open_count_ = 0;
    std::size_t max_open_volumes_ = kMaxOpenVolumes;
};

/// Sequential reader over an ordered list of `DataSlice` ranges spanning one or more volumes.
class SliceReader {
public:
    SliceReader(VolumeSet& volumes, std::span<const DataSlice> slices);

    [[nodiscard]] Result<std::size_t> read(std::span<std::byte> out);
    [[nodiscard]] std::uint64_t total_remaining() const noexcept { return total_remaining_; }

private:
    VolumeSet* volumes_ = nullptr;
    std::span<const DataSlice> slices_;
    std::size_t next_slice_ = 0;
    std::uint32_t cur_vol_ = 0;
    std::uint64_t cur_offset_ = 0;
    std::uint64_t cur_remaining_ = 0;
    std::uint64_t total_remaining_ = 0;
};

} // namespace unrarun::detail

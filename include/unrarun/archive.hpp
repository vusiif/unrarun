// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/entry.hpp>
#include <unrarun/error.hpp>
#include <unrarun/options.hpp>
#include <unrarun/stream.hpp>

#include <atomic>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <vector>

namespace unrarun {

namespace detail {
class FormatReader;
}

/// Detected container format of an opened archive.
enum class ArchiveFormat : std::uint8_t {
    Rar5 = 0,
    Rar4 = 1,
};

/// Unified RAR archive reader facade supporting RAR5/RAR7 and RAR 1.5-4.x.
///
/// Thread safety: A single `Archive` instance is not thread-safe for concurrent extraction calls;
/// `entries()` returns a span valid for the lifetime of the `Archive` (until moved-from or destroyed).
/// Moved-from `Archive` instances remain safely destructible and return empty/false/InvalidArgument.
class Archive {
public:
    [[nodiscard]] static Result<Archive> open(
        const std::filesystem::path& path,
        const OpenOptions& options = {});

    [[nodiscard]] static Result<Archive> open(
        std::shared_ptr<SeekableStream> stream,
        const OpenOptions& options = {});

    ~Archive();
    Archive(const Archive&) = delete;
    Archive& operator=(const Archive&) = delete;
    Archive(Archive&&) noexcept;
    Archive& operator=(Archive&&) noexcept;

    [[nodiscard]] ArchiveFormat format() const noexcept;
    [[nodiscard]] std::span<const EntryInfo> entries() const noexcept;
    [[nodiscard]] std::size_t volume_count() const noexcept;
    [[nodiscard]] bool is_solid() const noexcept;
    [[nodiscard]] bool is_multi_volume() const noexcept;
    [[nodiscard]] bool has_encrypted_headers() const noexcept;
    [[nodiscard]] bool needs_password() const noexcept;

    /// Checks password validity against stored header/member check values (or probes a minimal
    /// encrypted member when no password check value is present).
    [[nodiscard]] VoidResult verify_password(const std::atomic<bool>* cancel_flag = nullptr) const;

    /// Decompresses a single entry into memory.
    [[nodiscard]] Result<std::vector<std::byte>> read_entry(
        std::size_t index,
        const ExtractOptions& options = {});

    /// Decompresses a single entry into a caller-supplied Sink.
    [[nodiscard]] VoidResult extract_entry(
        std::size_t index,
        Sink& sink,
        const ExtractOptions& options = {});

    /// Streaming callback per entry during batch extraction.
    /// `on_begin` returns a Sink* to receive that entry's bytes, or nullptr to skip it.
    using BeginCallback = std::function<Result<Sink*>(std::size_t index, const EntryInfo& entry)>;
    using EndCallback = std::function<VoidResult(std::size_t index, const EntryInfo& entry)>;

    /// Extracts all (or callback-selected) entries in archive order, preserving solid decoder state.
    [[nodiscard]] VoidResult extract_stream(
        const BeginCallback& on_begin,
        const EndCallback& on_end = {},
        const ExtractOptions& options = {});

    /// Decompresses and verifies checksums of every entry without writing to disk.
    [[nodiscard]] VoidResult test_all(const ExtractOptions& options = {});

    /// Safely extracts all entries into `dest_dir` with path traversal and Windows reserved-name defenses.
    [[nodiscard]] VoidResult extract_all(
        const std::filesystem::path& dest_dir,
        const ExtractOptions& options = {});

private:
    explicit Archive(std::unique_ptr<detail::FormatReader> reader);
    std::unique_ptr<detail::FormatReader> reader_;
};

} // namespace unrarun

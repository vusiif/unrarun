// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/archive.hpp>
#include <unrarun/entry.hpp>
#include <unrarun/error.hpp>
#include <unrarun/options.hpp>
#include <unrarun/stream.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <thread>

namespace unrarun::detail {

/// Per-entry sink lease returned by `ParallelBeginCallback` on a worker thread.
/// Each lease is owned exclusively by the worker decoding that entry.
struct ParallelSinkLease {
    std::unique_ptr<Sink> sink;
    std::function<VoidResult()> commit;
    std::function<void()> abort;
};

/// Thread-safe callback invoked from worker threads to allocate a sink for an entry.
/// Returning `std::nullopt` skips writing output for that entry.
using ParallelBeginCallback = std::function<Result<std::optional<ParallelSinkLease>>(
    std::size_t index,
    const EntryInfo& entry)>;

/// Thread-safe optional callback used by Phase 2 (`-oi` file copies) to reopen a target
/// entry already committed to disk during Phase 1. Returning `nullptr` falls back to
/// decoding the target from the archive stream.
using OpenExtractedTargetCallback = std::function<Result<std::unique_ptr<SeekableStream>>(
    std::size_t target_index,
    const EntryInfo& target_entry)>;

[[nodiscard]] inline std::uint32_t resolve_worker_threads(std::uint32_t requested) noexcept {
    if (requested == 0u) {
        const unsigned int hw = std::thread::hardware_concurrency();
        if (hw == 0u) {
            return 1u;
        }
        return std::clamp<std::uint32_t>(static_cast<std::uint32_t>(hw), 1u, 16u);
    }
    return std::min<std::uint32_t>(requested, 64u);
}

[[nodiscard]] inline std::size_t worker_max_open_volumes(std::uint32_t workers) noexcept {
    constexpr std::size_t kTotalVolumeFdBudget = 64u;
    constexpr std::size_t kMaxPerWorkerVolumes = 16u;
    const std::size_t participants = static_cast<std::size_t>(workers) + 1u;
    return std::clamp<std::size_t>(kTotalVolumeFdBudget / participants, 1u, kMaxPerWorkerVolumes);
}

/// Internal format driver seam so v2 formats (RAR3/4, RAR1.5/2.0) plug into `Archive`
/// without breaking public headers or callers.
class FormatReader {
public:
    virtual ~FormatReader() = default;

    [[nodiscard]] virtual ArchiveFormat format() const noexcept = 0;
    [[nodiscard]] virtual std::span<const EntryInfo> entries() const noexcept = 0;
    [[nodiscard]] virtual std::size_t volume_count() const noexcept = 0;
    [[nodiscard]] virtual bool is_solid() const noexcept = 0;
    [[nodiscard]] virtual bool is_multi_volume() const noexcept = 0;
    [[nodiscard]] virtual bool has_encrypted_headers() const noexcept = 0;
    [[nodiscard]] virtual bool needs_password() const noexcept = 0;
    [[nodiscard]] virtual const DecodeLimits& limits() const noexcept = 0;
    [[nodiscard]] virtual VoidResult verify_password(
        const std::atomic<bool>* cancel_flag = nullptr) const = 0;

    [[nodiscard]] virtual VoidResult extract_entry(
        std::size_t index,
        Sink& sink,
        const ExtractOptions& options) = 0;

    [[nodiscard]] virtual VoidResult extract_stream(
        const Archive::BeginCallback& on_begin,
        const Archive::EndCallback& on_end,
        const ExtractOptions& options) = 0;

    /// Parallel extraction across independent non-solid entries or separate solid chains.
    /// `on_begin` MUST be thread-safe when `options.threads != 1`.
    [[nodiscard]] virtual VoidResult extract_parallel(
        const ParallelBeginCallback& on_begin,
        const ExtractOptions& options) = 0;

    /// Parallel extraction overload allowing Phase 2 (`-oi` file copies) to stream from
    /// targets already committed in Phase 1. Defaults to forwarding to the 2-arg overload.
    [[nodiscard]] virtual VoidResult extract_parallel(
        const ParallelBeginCallback& on_begin,
        const ExtractOptions& options,
        const OpenExtractedTargetCallback& open_extracted_target) {
        (void)open_extracted_target;
        return extract_parallel(on_begin, options);
    }
};

} // namespace unrarun::detail

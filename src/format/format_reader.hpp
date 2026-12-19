// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/archive.hpp>
#include <unrarun/entry.hpp>
#include <unrarun/error.hpp>
#include <unrarun/options.hpp>
#include <unrarun/stream.hpp>

#include <cstddef>
#include <span>

namespace unrarun::detail {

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
    [[nodiscard]] virtual VoidResult verify_password() const = 0;

    [[nodiscard]] virtual VoidResult extract_entry(
        std::size_t index,
        Sink& sink,
        const ExtractOptions& options) = 0;

    [[nodiscard]] virtual VoidResult extract_stream(
        const Archive::BeginCallback& on_begin,
        const Archive::EndCallback& on_end,
        const ExtractOptions& options) = 0;
};

} // namespace unrarun::detail

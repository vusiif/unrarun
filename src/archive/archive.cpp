// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/archive.hpp>

#include "core/safe_path.hpp"
#include "format/format_reader.hpp"
#include "format/rar5/rar5_reader.hpp"
#include "io/volume_set.hpp"

#include <chrono>
#include <fstream>

namespace unrarun {

Archive::Archive(std::unique_ptr<detail::FormatReader> reader) : reader_(std::move(reader)) {}
Archive::~Archive() = default;
Archive::Archive(Archive&&) noexcept = default;
Archive& Archive::operator=(Archive&&) noexcept = default;

Result<Archive> Archive::open(const std::filesystem::path& path, const OpenOptions& options) {
    auto fs = FileStream::open(path);
    if (!fs) {
        return std::unexpected(fs.error());
    }
    auto sig = detail::scan_rar_signature(**fs, options.allow_sfx, options.limits.max_sfx_scan_bytes);
    if (!sig) {
        return std::unexpected(sig.error());
    }
    if (sig->format == detail::DetectedFormat::Rar4) {
        return std::unexpected(make_error(
            ErrorCode::UnsupportedFormat,
            "RAR 1.5-4.x (RAR4) archives are planned for v2; v1 supports RAR5/RAR7"));
    }

    auto rar5 = detail::Rar5Reader::open_file(path, sig->offset, options);
    if (!rar5) {
        return std::unexpected(rar5.error());
    }
    return Archive(std::move(*rar5));
}

Result<Archive> Archive::open(std::shared_ptr<SeekableStream> stream, const OpenOptions& options) {
    if (!stream) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "stream must not be null"));
    }
    auto sig = detail::scan_rar_signature(*stream, options.allow_sfx, options.limits.max_sfx_scan_bytes);
    if (!sig) {
        return std::unexpected(sig.error());
    }
    if (sig->format == detail::DetectedFormat::Rar4) {
        return std::unexpected(make_error(
            ErrorCode::UnsupportedFormat,
            "RAR 1.5-4.x (RAR4) archives are planned for v2; v1 supports RAR5/RAR7"));
    }

    auto rar5 = detail::Rar5Reader::open_stream(std::move(stream), sig->offset, options);
    if (!rar5) {
        return std::unexpected(rar5.error());
    }
    return Archive(std::move(*rar5));
}

std::span<const EntryInfo> Archive::entries() const noexcept {
    return reader_->entries();
}

std::size_t Archive::volume_count() const noexcept {
    return reader_->volume_count();
}

bool Archive::is_solid() const noexcept {
    return reader_->is_solid();
}

bool Archive::is_multi_volume() const noexcept {
    return reader_->is_multi_volume();
}

bool Archive::has_encrypted_headers() const noexcept {
    return reader_->has_encrypted_headers();
}

bool Archive::needs_password() const noexcept {
    return reader_->needs_password();
}

VoidResult Archive::verify_password() const {
    return reader_->verify_password();
}

Result<std::vector<std::byte>> Archive::read_entry(std::size_t index, const ExtractOptions& options) {
    const auto all = entries();
    if (index >= all.size()) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "entry index out of range"));
    }
    const std::size_t reserve_bytes = (!all[index].size_unknown && all[index].unpacked_size <= (std::uint64_t{64} << 20))
        ? static_cast<std::size_t>(all[index].unpacked_size)
        : 0u;
    VectorSink sink(reserve_bytes);
    if (auto r = reader_->extract_entry(index, sink, options); !r) {
        return std::unexpected(r.error());
    }
    return sink.take();
}

VoidResult Archive::extract_entry(std::size_t index, Sink& sink, const ExtractOptions& options) {
    return reader_->extract_entry(index, sink, options);
}

VoidResult Archive::extract_stream(
    const BeginCallback& on_begin,
    const EndCallback& on_end,
    const ExtractOptions& options) {
    return reader_->extract_stream(on_begin, on_end, options);
}

VoidResult Archive::test_all(const ExtractOptions& options) {
    struct NullSink final : Sink {
        VoidResult write(std::span<const std::byte>) override { return {}; }
    } null_sink;

    ExtractOptions test_opts = options;
    test_opts.verify_checksum = true;
    return reader_->extract_stream(
        [&null_sink](std::size_t, const EntryInfo& e) -> Result<Sink*> {
            return (e.is_directory || e.is_link) ? nullptr : static_cast<Sink*>(&null_sink);
        },
        {},
        test_opts);
}

VoidResult Archive::extract_all(
    const std::filesystem::path& dest_dir,
    const ExtractOptions& options) {
    std::error_code ec;
    std::filesystem::create_directories(dest_dir, ec);
    if (ec) {
        return std::unexpected(make_error(ErrorCode::IoError, "failed to create destination directory: " + ec.message()));
    }

    struct DiskFileSink final : Sink {
        std::ofstream ofs;
        std::filesystem::path target_path;

        VoidResult open(const std::filesystem::path& path, bool overwrite) {
            std::error_code open_ec;
            if (!overwrite && std::filesystem::exists(path, open_ec)) {
                return std::unexpected(make_error(ErrorCode::IoError, "destination file already exists"));
            }
            if (path.has_parent_path()) {
                std::filesystem::create_directories(path.parent_path(), open_ec);
                if (open_ec) {
                    return std::unexpected(make_error(ErrorCode::IoError, "failed to create parent directory: " + open_ec.message()));
                }
            }
            ofs.open(path, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                return std::unexpected(make_error(ErrorCode::IoError, "failed to open destination file for writing"));
            }
            target_path = path;
            return {};
        }

        VoidResult write(std::span<const std::byte> data) override {
            if (!data.empty()) {
                ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
                if (!ofs) {
                    return std::unexpected(make_error(ErrorCode::IoError, "failed writing extracted file"));
                }
            }
            return {};
        }

        VoidResult close() {
            if (ofs.is_open()) {
                ofs.flush();
                if (!ofs) {
                    ofs.close();
                    return std::unexpected(make_error(ErrorCode::IoError, "failed flushing extracted file"));
                }
                ofs.close();
            }
            return {};
        }
    } file_sink;

    auto res = reader_->extract_stream(
        [&](std::size_t, const EntryInfo& e) -> Result<Sink*> {
            if (e.is_link) {
                // Skip symlinks/hardlinks defensively to avoid symlink escape attacks.
                return nullptr;
            }
            auto safe = detail::resolve_safe_extract_path(dest_dir, e.name);
            if (!safe) {
                return std::unexpected(safe.error());
            }
            if (e.is_directory) {
                std::error_code dir_ec;
                std::filesystem::create_directories(*safe, dir_ec);
                if (dir_ec) {
                    return std::unexpected(make_error(ErrorCode::IoError, "failed to create directory: " + dir_ec.message()));
                }
                return nullptr;
            }
            if (auto o = file_sink.open(*safe, options.overwrite_existing); !o) {
                return std::unexpected(o.error());
            }
            return static_cast<Sink*>(&file_sink);
        },
        [&](std::size_t, const EntryInfo& e) -> VoidResult {
            if (!e.is_directory && !e.is_link) {
                if (auto c = file_sink.close(); !c) {
                    return c;
                }
            }
            return {};
        },
        options);

    if (!res) {
        (void)file_sink.close();
        return res;
    }
    return {};
}

} // namespace unrarun

// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/unrarun_c.h>

#include <unrarun/archive.hpp>
#include <unrarun/entry.hpp>
#include <unrarun/error.hpp>
#include <unrarun/options.hpp>
#include <unrarun/stream.hpp>
#include <unrarun/version.hpp>

#include "crypto/secure_zero.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct unrarun_archive {
    explicit unrarun_archive(unrarun::Archive a) noexcept : archive(std::move(a)) {}
    unrarun::Archive archive;
};

namespace {

void clear_error(unrarun_error_t* err_out) noexcept {
    if (err_out != nullptr) {
        err_out->code = UNRARUN_OK;
        err_out->message[0] = '\0';
    }
}

void write_error(unrarun_error_t* err_out, unrarun_status_t code, std::string_view msg) noexcept {
    if (err_out == nullptr) {
        return;
    }
    err_out->code = code;
    const std::size_t max_copy = sizeof(err_out->message) - 1u;
    const std::size_t n = std::min(msg.size(), max_copy);
    if (n > 0u) {
        std::memcpy(err_out->message, msg.data(), n);
    }
    err_out->message[n] = '\0';
}

unrarun_status_t to_c_status(unrarun::ErrorCode code) noexcept {
    switch (code) {
        case unrarun::ErrorCode::Ok: return UNRARUN_OK;
        case unrarun::ErrorCode::IoError: return UNRARUN_ERR_IO;
        case unrarun::ErrorCode::UnexpectedEof: return UNRARUN_ERR_UNEXPECTED_EOF;
        case unrarun::ErrorCode::NotRarArchive: return UNRARUN_ERR_NOT_RAR_ARCHIVE;
        case unrarun::ErrorCode::UnsupportedFormat: return UNRARUN_ERR_UNSUPPORTED_FORMAT;
        case unrarun::ErrorCode::UnsupportedFeature: return UNRARUN_ERR_UNSUPPORTED_FEATURE;
        case unrarun::ErrorCode::CorruptHeader: return UNRARUN_ERR_CORRUPT_HEADER;
        case unrarun::ErrorCode::CorruptData: return UNRARUN_ERR_CORRUPT_DATA;
        case unrarun::ErrorCode::ChecksumMismatch: return UNRARUN_ERR_CHECKSUM_MISMATCH;
        case unrarun::ErrorCode::PasswordRequired: return UNRARUN_ERR_PASSWORD_REQUIRED;
        case unrarun::ErrorCode::WrongPassword: return UNRARUN_ERR_WRONG_PASSWORD;
        case unrarun::ErrorCode::MissingVolume: return UNRARUN_ERR_MISSING_VOLUME;
        case unrarun::ErrorCode::LimitExceeded: return UNRARUN_ERR_LIMIT_EXCEEDED;
        case unrarun::ErrorCode::InvalidPath: return UNRARUN_ERR_INVALID_PATH;
        case unrarun::ErrorCode::InvalidArgument: return UNRARUN_ERR_INVALID_ARGUMENT;
        case unrarun::ErrorCode::Cancelled: return UNRARUN_ERR_CANCELLED;
    }
    return UNRARUN_ERR_INTERNAL;
}

unrarun::ErrorCode to_cpp_error_code(unrarun_status_t status) noexcept {
    switch (status) {
        case UNRARUN_OK: return unrarun::ErrorCode::Ok;
        case UNRARUN_ERR_IO: return unrarun::ErrorCode::IoError;
        case UNRARUN_ERR_UNEXPECTED_EOF: return unrarun::ErrorCode::UnexpectedEof;
        case UNRARUN_ERR_NOT_RAR_ARCHIVE: return unrarun::ErrorCode::NotRarArchive;
        case UNRARUN_ERR_UNSUPPORTED_FORMAT: return unrarun::ErrorCode::UnsupportedFormat;
        case UNRARUN_ERR_UNSUPPORTED_FEATURE: return unrarun::ErrorCode::UnsupportedFeature;
        case UNRARUN_ERR_CORRUPT_HEADER: return unrarun::ErrorCode::CorruptHeader;
        case UNRARUN_ERR_CORRUPT_DATA: return unrarun::ErrorCode::CorruptData;
        case UNRARUN_ERR_CHECKSUM_MISMATCH: return unrarun::ErrorCode::ChecksumMismatch;
        case UNRARUN_ERR_PASSWORD_REQUIRED: return unrarun::ErrorCode::PasswordRequired;
        case UNRARUN_ERR_WRONG_PASSWORD: return unrarun::ErrorCode::WrongPassword;
        case UNRARUN_ERR_MISSING_VOLUME: return unrarun::ErrorCode::MissingVolume;
        case UNRARUN_ERR_LIMIT_EXCEEDED: return unrarun::ErrorCode::LimitExceeded;
        case UNRARUN_ERR_INVALID_PATH: return unrarun::ErrorCode::InvalidPath;
        case UNRARUN_ERR_INVALID_ARGUMENT: return unrarun::ErrorCode::InvalidArgument;
        case UNRARUN_ERR_CANCELLED: return unrarun::ErrorCode::Cancelled;
        case UNRARUN_ERR_INTERNAL: return unrarun::ErrorCode::IoError;
    }
    return unrarun::ErrorCode::IoError;
}

unrarun_status_t fail_from_error(unrarun_error_t* err_out, const unrarun::Error& err) noexcept {
    const unrarun_status_t st = to_c_status(err.code);
    write_error(err_out, st, err.message);
    return st;
}

unrarun_status_t fail_from_exception(unrarun_error_t* err_out, const std::exception& ex) noexcept {
    write_error(err_out, UNRARUN_ERR_INTERNAL, ex.what());
    return UNRARUN_ERR_INTERNAL;
}

unrarun_status_t fail_unknown_exception(unrarun_error_t* err_out) noexcept {
    write_error(err_out, UNRARUN_ERR_INTERNAL, "unexpected internal C++ exception");
    return UNRARUN_ERR_INTERNAL;
}

std::filesystem::path path_from_utf8(const char* utf8_path) {
    const std::string_view sv(utf8_path);
#ifdef _WIN32
    const std::u8string u8(reinterpret_cast<const char8_t*>(sv.data()), sv.size());
    return std::filesystem::path(u8);
#else
    return std::filesystem::path(sv);
#endif
}

struct OpenOptionsWipeGuard {
    unrarun::OpenOptions& opts;
    explicit OpenOptionsWipeGuard(unrarun::OpenOptions& o) noexcept : opts(o) {}
    ~OpenOptionsWipeGuard() {
        if (opts.password.has_value()) {
            unrarun::detail::secure_wipe(*opts.password);
        }
    }
    OpenOptionsWipeGuard(const OpenOptionsWipeGuard&) = delete;
    OpenOptionsWipeGuard& operator=(const OpenOptionsWipeGuard&) = delete;
};

unrarun::OpenOptions convert_open_options(const unrarun_open_options_t* c_opts) {
    unrarun::OpenOptions out{};
    if (c_opts == nullptr) {
        return out;
    }
    if (c_opts->password != nullptr) {
        out.password = std::string(c_opts->password);
    }
    out.limits.max_dictionary_bytes = c_opts->max_dictionary_bytes;
    out.limits.max_entry_unpacked_bytes = c_opts->max_entry_unpacked_bytes;
    out.limits.max_total_unpacked_bytes = c_opts->max_total_unpacked_bytes;
    out.limits.max_entries = c_opts->max_entries;
    out.limits.max_volumes = c_opts->max_volumes;
    out.limits.max_header_bytes = c_opts->max_header_bytes;
    out.limits.max_sfx_scan_bytes = c_opts->max_sfx_scan_bytes;
    out.limits.max_kdf_log = c_opts->max_kdf_log;
    out.limits.max_filter_block_bytes = c_opts->max_filter_block_bytes;
    out.limits.max_queued_filters = c_opts->max_queued_filters;
    out.limits.max_ppmd_memory_bytes = c_opts->max_ppmd_memory_bytes;
    out.limits.max_path_bytes = c_opts->max_path_bytes;
    out.limits.max_path_depth = c_opts->max_path_depth;
    out.allow_sfx = (c_opts->allow_sfx != 0);
    out.open_volumes = (c_opts->open_volumes != 0);
    return out;
}

constexpr std::size_t kMinOpenOptionsSize =
    offsetof(unrarun_open_options_t, open_volumes) + sizeof(int);
constexpr std::size_t kMinExtractOptionsSize =
    offsetof(unrarun_extract_options_t, preserve_mtime) + sizeof(int);
constexpr std::size_t kExtractOptionsThreadsEnd =
    offsetof(unrarun_extract_options_t, threads) + sizeof(std::uint32_t);
constexpr std::size_t kMinStreamVtableSize =
    offsetof(unrarun_stream_vtable_t, user_data) + sizeof(void*);
constexpr std::size_t kMinEntryInfoSize =
    offsetof(unrarun_entry_info_t, redirect_target) + sizeof(const char*);

bool validate_open_options(const unrarun_open_options_t* c_opts, unrarun_error_t* err_out) noexcept {
    if (c_opts == nullptr) {
        return true;
    }
    if (static_cast<std::size_t>(c_opts->struct_size) < kMinOpenOptionsSize) {
        write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "invalid open options struct_size");
        return false;
    }
    return true;
}

bool validate_extract_options(const unrarun_extract_options_t* c_opts, unrarun_error_t* err_out) noexcept {
    if (c_opts == nullptr) {
        return true;
    }
    if (static_cast<std::size_t>(c_opts->struct_size) < kMinExtractOptionsSize) {
        write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "invalid extract options struct_size");
        return false;
    }
    return true;
}

bool validate_stream_vtable(const unrarun_stream_vtable_t* vtable, unrarun_error_t* err_out) noexcept {
    if (vtable == nullptr) {
        write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "stream vtable and callbacks must not be null");
        return false;
    }
    if (static_cast<std::size_t>(vtable->struct_size) < kMinStreamVtableSize) {
        write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "invalid stream vtable struct_size");
        return false;
    }
    if (vtable->read == nullptr
        || vtable->seek == nullptr
        || vtable->tell == nullptr
        || vtable->size == nullptr) {
        write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "stream vtable and callbacks must not be null");
        return false;
    }
    return true;
}

unrarun::ExtractOptions convert_extract_options(const unrarun_extract_options_t* c_opts) noexcept {
    unrarun::ExtractOptions out{};
    if (c_opts == nullptr) {
        return out;
    }
    out.verify_checksum = (c_opts->verify_checksum != 0);
    out.overwrite_existing = (c_opts->overwrite_existing != 0);
    out.preserve_mtime = (c_opts->preserve_mtime != 0);
    if (static_cast<std::size_t>(c_opts->struct_size) >= kExtractOptionsThreadsEnd) {
        out.threads = c_opts->threads;
    }
    return out;
}

class CStreamAdapter final : public unrarun::SeekableStream {
public:
    explicit CStreamAdapter(const unrarun_stream_vtable_t& vtable) noexcept : vtable_(vtable) {}

    [[nodiscard]] unrarun::Result<std::size_t> read(std::span<std::byte> out) override {
        std::size_t n = 0;
        const unrarun_status_t st = vtable_.read(vtable_.user_data, out.data(), out.size(), &n);
        if (st != UNRARUN_OK) {
            return std::unexpected(unrarun::make_error(to_cpp_error_code(st), "C stream read callback failed"));
        }
        if (n > out.size()) {
            return std::unexpected(unrarun::make_error(unrarun::ErrorCode::IoError, "C stream read callback returned invalid count"));
        }
        return n;
    }

    [[nodiscard]] unrarun::VoidResult seek(std::uint64_t offset) override {
        const unrarun_status_t st = vtable_.seek(vtable_.user_data, offset);
        if (st != UNRARUN_OK) {
            return std::unexpected(unrarun::make_error(to_cpp_error_code(st), "C stream seek callback failed"));
        }
        return {};
    }

    [[nodiscard]] unrarun::Result<std::uint64_t> tell() const override {
        std::uint64_t pos = 0;
        const unrarun_status_t st = vtable_.tell(vtable_.user_data, &pos);
        if (st != UNRARUN_OK) {
            return std::unexpected(unrarun::make_error(to_cpp_error_code(st), "C stream tell callback failed"));
        }
        return pos;
    }

    [[nodiscard]] unrarun::Result<std::uint64_t> size() const override {
        std::uint64_t sz = 0;
        const unrarun_status_t st = vtable_.size(vtable_.user_data, &sz);
        if (st != UNRARUN_OK) {
            return std::unexpected(unrarun::make_error(to_cpp_error_code(st), "C stream size callback failed"));
        }
        return sz;
    }

private:
    unrarun_stream_vtable_t vtable_;
};

class CSinkAdapter final : public unrarun::Sink {
public:
    CSinkAdapter(unrarun_sink_fn fn, void* user_data) noexcept : fn_(fn), user_data_(user_data) {}

    [[nodiscard]] unrarun::VoidResult write(std::span<const std::byte> data) override {
        const unrarun_status_t st = fn_(data.data(), data.size(), user_data_);
        if (st != UNRARUN_OK) {
            return std::unexpected(unrarun::make_error(to_cpp_error_code(st), "C sink callback failed"));
        }
        return {};
    }

private:
    unrarun_sink_fn fn_;
    void* user_data_;
};

} // namespace

extern "C" {

const char* unrarun_version_string(void) {
    try {
        static const std::string kVersion{unrarun::version_string()};
        return kVersion.c_str();
    } catch (...) {
        return "0.0.0";
    }
}

const char* unrarun_status_name(unrarun_status_t status) {
    switch (status) {
        case UNRARUN_OK: return "Ok";
        case UNRARUN_ERR_IO: return "IoError";
        case UNRARUN_ERR_UNEXPECTED_EOF: return "UnexpectedEof";
        case UNRARUN_ERR_NOT_RAR_ARCHIVE: return "NotRarArchive";
        case UNRARUN_ERR_UNSUPPORTED_FORMAT: return "UnsupportedFormat";
        case UNRARUN_ERR_UNSUPPORTED_FEATURE: return "UnsupportedFeature";
        case UNRARUN_ERR_CORRUPT_HEADER: return "CorruptHeader";
        case UNRARUN_ERR_CORRUPT_DATA: return "CorruptData";
        case UNRARUN_ERR_CHECKSUM_MISMATCH: return "ChecksumMismatch";
        case UNRARUN_ERR_PASSWORD_REQUIRED: return "PasswordRequired";
        case UNRARUN_ERR_WRONG_PASSWORD: return "WrongPassword";
        case UNRARUN_ERR_MISSING_VOLUME: return "MissingVolume";
        case UNRARUN_ERR_LIMIT_EXCEEDED: return "LimitExceeded";
        case UNRARUN_ERR_INVALID_PATH: return "InvalidPath";
        case UNRARUN_ERR_INVALID_ARGUMENT: return "InvalidArgument";
        case UNRARUN_ERR_CANCELLED: return "Cancelled";
        case UNRARUN_ERR_INTERNAL: return "InternalError";
    }
    return "Unknown";
}

void unrarun_open_options_init(unrarun_open_options_t* opts) {
    if (opts == nullptr) {
        return;
    }
    std::memset(opts, 0, sizeof(*opts));
    opts->struct_size = static_cast<std::uint32_t>(sizeof(*opts));
    try {
        const unrarun::OpenOptions defaults{};
        opts->password = nullptr;
        opts->max_dictionary_bytes = defaults.limits.max_dictionary_bytes;
        opts->max_entry_unpacked_bytes = defaults.limits.max_entry_unpacked_bytes;
        opts->max_total_unpacked_bytes = defaults.limits.max_total_unpacked_bytes;
        opts->max_entries = defaults.limits.max_entries;
        opts->max_volumes = defaults.limits.max_volumes;
        opts->max_header_bytes = defaults.limits.max_header_bytes;
        opts->max_sfx_scan_bytes = defaults.limits.max_sfx_scan_bytes;
        opts->max_kdf_log = defaults.limits.max_kdf_log;
        opts->max_filter_block_bytes = defaults.limits.max_filter_block_bytes;
        opts->max_queued_filters = defaults.limits.max_queued_filters;
        opts->max_ppmd_memory_bytes = defaults.limits.max_ppmd_memory_bytes;
        opts->max_path_bytes = defaults.limits.max_path_bytes;
        opts->max_path_depth = defaults.limits.max_path_depth;
        opts->allow_sfx = defaults.allow_sfx ? 1 : 0;
        opts->open_volumes = defaults.open_volumes ? 1 : 0;
    } catch (...) {
        std::memset(opts, 0, sizeof(*opts));
        opts->struct_size = static_cast<std::uint32_t>(sizeof(*opts));
    }
}

void unrarun_extract_options_init(unrarun_extract_options_t* opts) {
    if (opts == nullptr) {
        return;
    }
    std::memset(opts, 0, sizeof(*opts));
    opts->struct_size = static_cast<std::uint32_t>(sizeof(*opts));
    try {
        const unrarun::ExtractOptions defaults{};
        opts->verify_checksum = defaults.verify_checksum ? 1 : 0;
        opts->overwrite_existing = defaults.overwrite_existing ? 1 : 0;
        opts->preserve_mtime = defaults.preserve_mtime ? 1 : 0;
        opts->threads = defaults.threads;
    } catch (...) {
        std::memset(opts, 0, sizeof(*opts));
        opts->struct_size = static_cast<std::uint32_t>(sizeof(*opts));
    }
}

unrarun_status_t unrarun_archive_open_file(
    const char* utf8_path,
    const unrarun_open_options_t* opts,
    unrarun_archive_t** out_archive,
    unrarun_error_t* err_out) {
    try {
        if (out_archive == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "out_archive must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        *out_archive = nullptr;
        if (utf8_path == nullptr || utf8_path[0] == '\0') {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "utf8_path must not be null or empty");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        if (!validate_open_options(opts, err_out)) {
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }

        unrarun::OpenOptions cpp_opts = convert_open_options(opts);
        OpenOptionsWipeGuard wipe(cpp_opts);

        auto res = unrarun::Archive::open(path_from_utf8(utf8_path), cpp_opts);
        if (!res) {
            return fail_from_error(err_out, res.error());
        }
        *out_archive = new unrarun_archive(std::move(*res));
        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

unrarun_status_t unrarun_archive_open_stream(
    const unrarun_stream_vtable_t* vtable,
    const unrarun_open_options_t* opts,
    unrarun_archive_t** out_archive,
    unrarun_error_t* err_out) {
    try {
        if (out_archive == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "out_archive must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        *out_archive = nullptr;
        if (!validate_stream_vtable(vtable, err_out)) {
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        if (!validate_open_options(opts, err_out)) {
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }

        unrarun::OpenOptions cpp_opts = convert_open_options(opts);
        OpenOptionsWipeGuard wipe(cpp_opts);

        auto stream = std::make_shared<CStreamAdapter>(*vtable);
        auto res = unrarun::Archive::open(std::move(stream), cpp_opts);
        if (!res) {
            return fail_from_error(err_out, res.error());
        }
        *out_archive = new unrarun_archive(std::move(*res));
        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

void unrarun_archive_close(unrarun_archive_t* archive) {
    try {
        delete archive;
    } catch (...) {
    }
}

unrarun_format_t unrarun_archive_format(const unrarun_archive_t* archive) {
    if (archive == nullptr) {
        return UNRARUN_FORMAT_RAR5;
    }
    try {
        return archive->archive.format() == unrarun::ArchiveFormat::Rar4
            ? UNRARUN_FORMAT_RAR4
            : UNRARUN_FORMAT_RAR5;
    } catch (...) {
        return UNRARUN_FORMAT_RAR5;
    }
}

size_t unrarun_archive_entry_count(const unrarun_archive_t* archive) {
    if (archive == nullptr) {
        return 0u;
    }
    try {
        return archive->archive.entries().size();
    } catch (...) {
        return 0u;
    }
}

int unrarun_archive_is_solid(const unrarun_archive_t* archive) {
    if (archive == nullptr) {
        return 0;
    }
    try {
        return archive->archive.is_solid() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int unrarun_archive_is_multi_volume(const unrarun_archive_t* archive) {
    if (archive == nullptr) {
        return 0;
    }
    try {
        return archive->archive.is_multi_volume() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int unrarun_archive_has_encrypted_headers(const unrarun_archive_t* archive) {
    if (archive == nullptr) {
        return 0;
    }
    try {
        return archive->archive.has_encrypted_headers() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int unrarun_archive_needs_password(const unrarun_archive_t* archive) {
    if (archive == nullptr) {
        return 0;
    }
    try {
        return archive->archive.needs_password() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

size_t unrarun_archive_volume_count(const unrarun_archive_t* archive) {
    if (archive == nullptr) {
        return 0u;
    }
    try {
        return archive->archive.volume_count();
    } catch (...) {
        return 0u;
    }
}

unrarun_status_t unrarun_archive_entry_info(
    const unrarun_archive_t* archive,
    size_t index,
    unrarun_entry_info_t* out_info,
    unrarun_error_t* err_out) {
    try {
        if (archive == nullptr || out_info == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "archive and out_info must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        if (out_info->struct_size != 0u &&
            static_cast<std::size_t>(out_info->struct_size) < kMinEntryInfoSize) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "invalid entry_info struct_size");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        const auto entries = archive->archive.entries();
        if (index >= entries.size()) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "entry index out of range");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }

        const unrarun::EntryInfo& e = entries[index];
        std::memset(out_info, 0, sizeof(*out_info));
        out_info->struct_size = static_cast<std::uint32_t>(sizeof(*out_info));
        out_info->name = e.name.c_str();
        out_info->raw_name = e.raw_name.empty()
            ? nullptr
            : reinterpret_cast<const std::uint8_t*>(e.raw_name.data());
        out_info->raw_name_size = e.raw_name.size();

        out_info->unpacked_size = e.unpacked_size;
        out_info->packed_size = e.packed_size;
        out_info->attributes = e.attributes;
        out_info->dictionary_size = e.dictionary_size;

        out_info->method = e.method;
        out_info->algorithm_version = e.algorithm_version;

        out_info->is_directory = e.is_directory ? 1 : 0;
        out_info->is_link = e.is_link ? 1 : 0;
        out_info->is_encrypted = e.is_encrypted ? 1 : 0;
        out_info->is_solid = e.is_solid ? 1 : 0;
        out_info->split_before = e.split_before ? 1 : 0;
        out_info->split_after = e.split_after ? 1 : 0;
        out_info->size_unknown = e.size_unknown ? 1 : 0;

        if (e.mtime_unix_seconds.has_value()) {
            out_info->has_mtime = 1;
            out_info->mtime_unix_seconds = *e.mtime_unix_seconds;
            out_info->mtime_nanoseconds = e.mtime_nanoseconds;
        }
        if (e.dos_time.has_value()) {
            out_info->has_dos_time = 1;
            out_info->dos_time = *e.dos_time;
        }
        if (e.crc32.has_value()) {
            out_info->has_crc32 = 1;
            out_info->crc32 = *e.crc32;
        }
        if (e.blake2sp.has_value()) {
            out_info->has_blake2sp = 1;
            std::memcpy(out_info->blake2sp, e.blake2sp->data(), 32u);
        }
        if (e.redirect_target.has_value()) {
            out_info->redirect_target = e.redirect_target->c_str();
        }

        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

unrarun_status_t unrarun_archive_verify_password(
    const unrarun_archive_t* archive,
    unrarun_error_t* err_out) {
    try {
        if (archive == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "archive must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        auto res = archive->archive.verify_password();
        if (!res) {
            return fail_from_error(err_out, res.error());
        }
        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

unrarun_status_t unrarun_archive_read_entry(
    unrarun_archive_t* archive,
    size_t index,
    const unrarun_extract_options_t* opts,
    uint8_t** out_data,
    size_t* out_size,
    unrarun_error_t* err_out) {
    try {
        if (out_data == nullptr || out_size == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "out_data and out_size must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        *out_data = nullptr;
        *out_size = 0u;
        if (archive == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "archive must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        if (!validate_extract_options(opts, err_out)) {
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }

        const unrarun::ExtractOptions cpp_opts = convert_extract_options(opts);
        auto res = archive->archive.read_entry(index, cpp_opts);
        if (!res) {
            return fail_from_error(err_out, res.error());
        }

        const std::size_t n = res->size();
        if (n > 0u) {
            void* buf = std::malloc(n);
            if (buf == nullptr) {
                write_error(err_out, UNRARUN_ERR_INTERNAL, "out of memory allocating entry buffer");
                return UNRARUN_ERR_INTERNAL;
            }
            std::memcpy(buf, res->data(), n);
            *out_data = static_cast<std::uint8_t*>(buf);
            *out_size = n;
        }

        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

void unrarun_free_buffer(void* ptr) {
    try {
        std::free(ptr);
    } catch (...) {
    }
}

unrarun_status_t unrarun_archive_extract_entry(
    unrarun_archive_t* archive,
    size_t index,
    unrarun_sink_fn sink,
    void* user_data,
    const unrarun_extract_options_t* opts,
    unrarun_error_t* err_out) {
    try {
        if (archive == nullptr || sink == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "archive and sink must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        if (!validate_extract_options(opts, err_out)) {
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        CSinkAdapter adapter(sink, user_data);
        const unrarun::ExtractOptions cpp_opts = convert_extract_options(opts);
        auto res = archive->archive.extract_entry(index, adapter, cpp_opts);
        if (!res) {
            return fail_from_error(err_out, res.error());
        }
        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

unrarun_status_t unrarun_archive_test_all(
    unrarun_archive_t* archive,
    const unrarun_extract_options_t* opts,
    unrarun_error_t* err_out) {
    try {
        if (archive == nullptr) {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "archive must not be null");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        if (!validate_extract_options(opts, err_out)) {
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        const unrarun::ExtractOptions cpp_opts = convert_extract_options(opts);
        auto res = archive->archive.test_all(cpp_opts);
        if (!res) {
            return fail_from_error(err_out, res.error());
        }
        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

unrarun_status_t unrarun_archive_extract_all(
    unrarun_archive_t* archive,
    const char* utf8_dest_dir,
    const unrarun_extract_options_t* opts,
    unrarun_error_t* err_out) {
    try {
        if (archive == nullptr || utf8_dest_dir == nullptr || utf8_dest_dir[0] == '\0') {
            write_error(err_out, UNRARUN_ERR_INVALID_ARGUMENT, "archive and utf8_dest_dir must not be null or empty");
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        if (!validate_extract_options(opts, err_out)) {
            return UNRARUN_ERR_INVALID_ARGUMENT;
        }
        const unrarun::ExtractOptions cpp_opts = convert_extract_options(opts);
        auto res = archive->archive.extract_all(path_from_utf8(utf8_dest_dir), cpp_opts);
        if (!res) {
            return fail_from_error(err_out, res.error());
        }
        clear_error(err_out);
        return UNRARUN_OK;
    } catch (const std::exception& ex) {
        return fail_from_exception(err_out, ex);
    } catch (...) {
        return fail_unknown_exception(err_out);
    }
}

} /* extern "C" */

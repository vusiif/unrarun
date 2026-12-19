// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/archive.hpp>

#include "core/safe_path.hpp"
#include "format/format_reader.hpp"
#include "format/rar4/rar4_reader.hpp"
#include "format/rar5/rar5_reader.hpp"
#include "io/volume_set.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace unrarun {

namespace {

std::atomic<std::uint64_t> g_tmp_counter{0};

std::filesystem::path make_temp_sibling_path(
    const std::filesystem::path& target_path,
    std::uint64_t attempt) {
#ifdef _WIN32
    const auto pid = static_cast<std::uint64_t>(GetCurrentProcessId());
#else
    const auto pid = static_cast<std::uint64_t>(::getpid());
#endif
    const std::uint64_t seq = g_tmp_counter.fetch_add(1u, std::memory_order_relaxed);
    const std::string name = ".unrarun_tmp_" + std::to_string(pid) + "_" +
                             std::to_string(seq) + "_" + std::to_string(attempt);
    return target_path.parent_path() / name;
}

#ifdef _WIN32
constexpr std::int64_t kUnixToWinEpochSeconds = 11644473600LL;
constexpr std::int64_t kTicksPerSecond = 10000000LL;
constexpr std::int64_t kMaxWinSeconds =
    (std::numeric_limits<std::int64_t>::max() / kTicksPerSecond) - 1LL;

bool unix_to_filetime(std::int64_t unix_sec, std::uint32_t nsec, FILETIME& out) noexcept {
    if (unix_sec < -kUnixToWinEpochSeconds) {
        return false;
    }
    if (unix_sec > (kMaxWinSeconds - kUnixToWinEpochSeconds)) {
        return false;
    }
    const std::uint32_t clamped_nsec = std::min<std::uint32_t>(nsec, 999999999u);
    const std::uint64_t ticks =
        static_cast<std::uint64_t>(unix_sec + kUnixToWinEpochSeconds) *
            static_cast<std::uint64_t>(kTicksPerSecond) +
        static_cast<std::uint64_t>(clamped_nsec / 100u);
    out.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFu);
    out.dwHighDateTime = static_cast<DWORD>((ticks >> 32) & 0xFFFFFFFFu);
    return true;
}

void apply_mtime_handle(HANDLE h, std::int64_t unix_sec, std::uint32_t nsec) noexcept {
    FILETIME ft{};
    if (unix_to_filetime(unix_sec, nsec, ft)) {
        (void)SetFileTime(h, nullptr, nullptr, &ft);
    }
}

void apply_dir_mtime(
    const std::filesystem::path& dir_path,
    std::int64_t unix_sec,
    std::uint32_t nsec) noexcept {
    FILETIME ft{};
    if (!unix_to_filetime(unix_sec, nsec, ft)) {
        return;
    }
    HANDLE h = CreateFileW(
        dir_path.c_str(),
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileInformationByHandle(h, &info) != 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0u) {
        (void)SetFileTime(h, nullptr, nullptr, &ft);
    }
    (void)CloseHandle(h);
}
#else
bool make_mtime_timespec(std::int64_t unix_sec, std::uint32_t nsec, struct timespec& out) noexcept {
    if constexpr (sizeof(time_t) < sizeof(std::int64_t)) {
        if (unix_sec < static_cast<std::int64_t>(std::numeric_limits<time_t>::min()) ||
            unix_sec > static_cast<std::int64_t>(std::numeric_limits<time_t>::max())) {
            return false;
        }
    }
    const std::uint32_t clamped_nsec = std::min<std::uint32_t>(nsec, 999999999u);
    out.tv_sec = static_cast<time_t>(unix_sec);
    out.tv_nsec = static_cast<long>(clamped_nsec);
    return true;
}

void apply_mtime_fd(int fd, std::int64_t unix_sec, std::uint32_t nsec) noexcept {
    struct timespec times[2]{};
    times[0].tv_nsec = UTIME_OMIT;
    if (make_mtime_timespec(unix_sec, nsec, times[1])) {
        (void)::futimens(fd, times);
    }
}

void apply_dir_mtime(
    const std::filesystem::path& dir_path,
    std::int64_t unix_sec,
    std::uint32_t nsec) noexcept {
    struct timespec times[2]{};
    times[0].tv_nsec = UTIME_OMIT;
    if (make_mtime_timespec(unix_sec, nsec, times[1])) {
        (void)::utimensat(AT_FDCWD, dir_path.c_str(), times, AT_SYMLINK_NOFOLLOW);
    }
}
#endif

bool path_component_equal(const std::filesystem::path& a, const std::filesystem::path& b) {
#if defined(_WIN32)
    const std::wstring& sa = a.native();
    const std::wstring& sb = b.native();
    if (sa.size() != sb.size()) {
        return false;
    }
    if (sa.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return sa == sb;
    }
    return CompareStringOrdinal(
               sa.data(), static_cast<int>(sa.size()),
               sb.data(), static_cast<int>(sb.size()),
               TRUE) == CSTR_EQUAL;
#elif defined(__APPLE__)
    const std::string& sa = a.native();
    const std::string& sb = b.native();
    if (sa.size() != sb.size()) {
        return false;
    }
    for (std::size_t i = 0; i < sa.size(); ++i) {
        const auto ca = static_cast<unsigned char>(sa[i]);
        const auto cb = static_cast<unsigned char>(sb[i]);
        const auto la = (ca >= 'A' && ca <= 'Z') ? static_cast<unsigned char>(ca - 'A' + 'a') : ca;
        const auto lb = (cb >= 'A' && cb <= 'Z') ? static_cast<unsigned char>(cb - 'A' + 'a') : cb;
        if (la != lb) {
            return false;
        }
    }
    return true;
#else
    return a == b;
#endif
}

bool is_within_root(const std::filesystem::path& root, const std::filesystem::path& candidate) {
    auto r_it = root.begin();
    auto c_it = candidate.begin();
    for (; r_it != root.end(); ++r_it, ++c_it) {
        if (c_it == candidate.end() || !path_component_equal(*r_it, *c_it)) {
            return false;
        }
    }
    return true;
}

bool paths_equal(const std::filesystem::path& a, const std::filesystem::path& b) {
    auto ia = a.begin();
    auto ib = b.begin();
    for (; ia != a.end() && ib != b.end(); ++ia, ++ib) {
        if (!path_component_equal(*ia, *ib)) {
            return false;
        }
    }
    return ia == a.end() && ib == b.end();
}

Error moved_from_error() {
    return make_error(ErrorCode::InvalidArgument, "archive has been moved from");
}

} // namespace

Archive::Archive(std::unique_ptr<detail::FormatReader> reader) : reader_(std::move(reader)) {}
Archive::~Archive() = default;
Archive::Archive(Archive&&) noexcept = default;
Archive& Archive::operator=(Archive&&) noexcept = default;

Result<Archive> Archive::open(const std::filesystem::path& path, const OpenOptions& options) {
    if (options.cancel_flag && options.cancel_flag->load(std::memory_order_relaxed)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    auto fs = FileStream::open(path);
    if (!fs) {
        return std::unexpected(fs.error());
    }
    auto sig = detail::scan_rar_signature(**fs, options.allow_sfx, options.limits.max_sfx_scan_bytes);
    if (!sig) {
        return std::unexpected(sig.error());
    }
    if (sig->format == detail::DetectedFormat::Rar4) {
        auto rar4 = detail::Rar4Reader::open_file(path, std::move(*fs), sig->offset, options);
        if (!rar4) {
            return std::unexpected(rar4.error());
        }
        return Archive(std::move(*rar4));
    }

    auto rar5 = detail::Rar5Reader::open_file(path, std::move(*fs), sig->offset, options);
    if (!rar5) {
        return std::unexpected(rar5.error());
    }
    return Archive(std::move(*rar5));
}

Result<Archive> Archive::open(std::shared_ptr<SeekableStream> stream, const OpenOptions& options) {
    if (!stream) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "stream must not be null"));
    }
    if (options.cancel_flag && options.cancel_flag->load(std::memory_order_relaxed)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
    }
    auto sig = detail::scan_rar_signature(*stream, options.allow_sfx, options.limits.max_sfx_scan_bytes);
    if (!sig) {
        return std::unexpected(sig.error());
    }
    if (sig->format == detail::DetectedFormat::Rar4) {
        auto rar4 = detail::Rar4Reader::open_stream(std::move(stream), sig->offset, options);
        if (!rar4) {
            return std::unexpected(rar4.error());
        }
        return Archive(std::move(*rar4));
    }

    auto rar5 = detail::Rar5Reader::open_stream(std::move(stream), sig->offset, options);
    if (!rar5) {
        return std::unexpected(rar5.error());
    }
    return Archive(std::move(*rar5));
}

ArchiveFormat Archive::format() const noexcept {
    if (!reader_) {
        return ArchiveFormat::Rar5;
    }
    return reader_->format();
}

std::span<const EntryInfo> Archive::entries() const noexcept {
    if (!reader_) {
        return {};
    }
    return reader_->entries();
}

std::size_t Archive::volume_count() const noexcept {
    if (!reader_) {
        return 0;
    }
    return reader_->volume_count();
}

bool Archive::is_solid() const noexcept {
    if (!reader_) {
        return false;
    }
    return reader_->is_solid();
}

bool Archive::is_multi_volume() const noexcept {
    if (!reader_) {
        return false;
    }
    return reader_->is_multi_volume();
}

bool Archive::has_encrypted_headers() const noexcept {
    if (!reader_) {
        return false;
    }
    return reader_->has_encrypted_headers();
}

bool Archive::needs_password() const noexcept {
    if (!reader_) {
        return false;
    }
    return reader_->needs_password();
}

VoidResult Archive::verify_password() const {
    if (!reader_) {
        return std::unexpected(moved_from_error());
    }
    return reader_->verify_password();
}

Result<std::vector<std::byte>> Archive::read_entry(std::size_t index, const ExtractOptions& options) {
    if (!reader_) {
        return std::unexpected(moved_from_error());
    }
    const auto all = entries();
    if (index >= all.size()) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "entry index out of range"));
    }
    const auto& entry = all[index];
    const auto& lim = reader_->limits();
    std::size_t reserve_bytes = 0;
    if (!entry.is_directory && !entry.is_link && !entry.size_unknown) {
        const bool exceeds_entry =
            lim.max_entry_unpacked_bytes > 0 && entry.unpacked_size > lim.max_entry_unpacked_bytes;
        const bool exceeds_total =
            lim.max_total_unpacked_bytes > 0 && entry.unpacked_size > lim.max_total_unpacked_bytes;
        if (!exceeds_entry && !exceeds_total) {
            std::uint64_t cap = std::uint64_t{64} << 20;
            if (lim.max_entry_unpacked_bytes > 0) {
                cap = std::min(cap, lim.max_entry_unpacked_bytes);
            }
            if (lim.max_total_unpacked_bytes > 0) {
                cap = std::min(cap, lim.max_total_unpacked_bytes);
            }
            if (entry.unpacked_size <= cap) {
                reserve_bytes = static_cast<std::size_t>(entry.unpacked_size);
            }
        }
    }
    VectorSink sink(reserve_bytes);
    if (auto r = reader_->extract_entry(index, sink, options); !r) {
        return std::unexpected(r.error());
    }
    return sink.take();
}

VoidResult Archive::extract_entry(std::size_t index, Sink& sink, const ExtractOptions& options) {
    if (!reader_) {
        return std::unexpected(moved_from_error());
    }
    return reader_->extract_entry(index, sink, options);
}

VoidResult Archive::extract_stream(
    const BeginCallback& on_begin,
    const EndCallback& on_end,
    const ExtractOptions& options) {
    if (!reader_) {
        return std::unexpected(moved_from_error());
    }
    return reader_->extract_stream(on_begin, on_end, options);
}

VoidResult Archive::test_all(const ExtractOptions& options) {
    if (!reader_) {
        return std::unexpected(moved_from_error());
    }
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
    if (!reader_) {
        return std::unexpected(moved_from_error());
    }
    if (dest_dir.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidArgument, "destination directory must not be empty"));
    }

    std::error_code ec;
    std::filesystem::create_directories(dest_dir, ec);
    if (ec) {
        return std::unexpected(make_error(ErrorCode::IoError, "failed to create destination directory: " + ec.message()));
    }
    if (!std::filesystem::is_directory(dest_dir, ec) || ec) {
        return std::unexpected(make_error(
            ErrorCode::InvalidArgument,
            ec ? ("failed to inspect destination directory: " + ec.message())
               : "destination path is not a directory"));
    }

    struct DiskFileSink final : Sink {
#ifdef _WIN32
        HANDLE handle = INVALID_HANDLE_VALUE;
#else
        int fd = -1;
#endif
        std::filesystem::path target_path;
        std::filesystem::path tmp_path;
        bool overwrite = false;
        std::optional<std::int64_t> mtime_unix_seconds;
        std::uint32_t mtime_nanoseconds = 0;

        ~DiskFileSink() override {
            abort();
        }

        VoidResult open(
            const std::filesystem::path& path,
            bool allow_overwrite,
            std::optional<std::int64_t> mtime_sec,
            std::uint32_t mtime_nsec) {
            abort();

            std::error_code open_ec;
            const bool exists = std::filesystem::exists(path, open_ec);
            if (open_ec) {
                return std::unexpected(make_error(
                    ErrorCode::IoError, "failed to check destination file: " + open_ec.message()));
            }
            if (!allow_overwrite && exists) {
                return std::unexpected(make_error(ErrorCode::IoError, "destination file already exists"));
            }
            if (path.has_parent_path()) {
                std::filesystem::create_directories(path.parent_path(), open_ec);
                if (open_ec) {
                    return std::unexpected(make_error(
                        ErrorCode::IoError, "failed to create parent directory: " + open_ec.message()));
                }
            }

            constexpr std::uint64_t kMaxAttempts = 64;
            for (std::uint64_t attempt = 0; attempt < kMaxAttempts; ++attempt) {
                std::filesystem::path candidate = make_temp_sibling_path(path, attempt);
#ifdef _WIN32
                HANDLE h = CreateFileW(
                    candidate.c_str(),
                    GENERIC_WRITE,
                    0,
                    nullptr,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
                if (h == INVALID_HANDLE_VALUE) {
                    const DWORD err = GetLastError();
                    if (err == ERROR_FILE_EXISTS) {
                        continue;
                    }
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed to create temporary file for extraction (Win32 error " +
                            std::to_string(err) + ")"));
                }
                handle = h;
#else
                const int new_fd = ::open(candidate.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0666);
                if (new_fd < 0) {
                    const int err = errno;
                    if (err == EEXIST) {
                        continue;
                    }
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed to create temporary file for extraction: " +
                            std::error_code(err, std::generic_category()).message()));
                }
                fd = new_fd;
#endif
                target_path = path;
                tmp_path = std::move(candidate);
                overwrite = allow_overwrite;
                mtime_unix_seconds = mtime_sec;
                mtime_nanoseconds = mtime_nsec;
                return {};
            }

            return std::unexpected(make_error(
                ErrorCode::IoError, "failed to allocate unique temporary file for extraction"));
        }

        VoidResult write(std::span<const std::byte> data) override {
            if (data.empty()) {
                return {};
            }
            const std::byte* ptr = data.data();
            std::size_t remaining = data.size();
#ifdef _WIN32
            if (handle == INVALID_HANDLE_VALUE) {
                return std::unexpected(make_error(ErrorCode::IoError, "temp file handle is not open"));
            }
            while (remaining > 0) {
                const auto chunk = static_cast<DWORD>(std::min<std::size_t>(
                    remaining, static_cast<std::size_t>(std::numeric_limits<DWORD>::max())));
                DWORD written = 0;
                if (WriteFile(handle, ptr, chunk, &written, nullptr) == 0) {
                    const DWORD err = GetLastError();
                    abort();
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed writing extracted file (Win32 error " + std::to_string(err) + ")"));
                }
                if (written == 0) {
                    abort();
                    return std::unexpected(make_error(ErrorCode::IoError, "short write to extracted file"));
                }
                ptr += written;
                remaining -= written;
            }
#else
            if (fd < 0) {
                return std::unexpected(make_error(ErrorCode::IoError, "temp file descriptor is not open"));
            }
            while (remaining > 0) {
                const ssize_t n = ::write(fd, ptr, remaining);
                if (n < 0) {
                    const int err = errno;
                    if (err == EINTR) {
                        continue;
                    }
                    abort();
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed writing extracted file: " +
                            std::error_code(err, std::generic_category()).message()));
                }
                if (n == 0) {
                    abort();
                    return std::unexpected(make_error(ErrorCode::IoError, "short write to extracted file"));
                }
                ptr += static_cast<std::size_t>(n);
                remaining -= static_cast<std::size_t>(n);
            }
#endif
            return {};
        }

        VoidResult commit() {
#ifdef _WIN32
            if (handle == INVALID_HANDLE_VALUE) {
                abort();
                return std::unexpected(make_error(ErrorCode::IoError, "temp file handle is not open"));
            }
            if (mtime_unix_seconds.has_value()) {
                apply_mtime_handle(handle, *mtime_unix_seconds, mtime_nanoseconds);
            }
            const BOOL close_ok = CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
            if (close_ok == 0) {
                const DWORD err = GetLastError();
                abort();
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed closing extracted file (Win32 error " + std::to_string(err) + ")"));
            }
            const DWORD move_flags = overwrite ? MOVEFILE_REPLACE_EXISTING : 0u;
            if (MoveFileExW(tmp_path.c_str(), target_path.c_str(), move_flags) == 0) {
                const DWORD err = GetLastError();
                abort();
                const bool already_exists = (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS);
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    already_exists
                        ? "destination file already exists"
                        : ("failed moving extracted file into place (Win32 error " +
                           std::to_string(err) + ")")));
            }
#else
            if (fd < 0) {
                abort();
                return std::unexpected(make_error(ErrorCode::IoError, "temp file descriptor is not open"));
            }
            if (mtime_unix_seconds.has_value()) {
                apply_mtime_fd(fd, *mtime_unix_seconds, mtime_nanoseconds);
            }
            const int close_rc = ::close(fd);
            const int close_err = (close_rc != 0) ? errno : 0;
            fd = -1;
            if (close_rc != 0) {
                abort();
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed closing extracted file: " +
                        std::error_code(close_err, std::generic_category()).message()));
            }
            if (overwrite) {
                if (::rename(tmp_path.c_str(), target_path.c_str()) != 0) {
                    const int err = errno;
                    abort();
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed moving extracted file into place: " +
                            std::error_code(err, std::generic_category()).message()));
                }
            } else {
                if (::link(tmp_path.c_str(), target_path.c_str()) != 0) {
                    const int err = errno;
                    abort();
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        (err == EEXIST)
                            ? "destination file already exists"
                            : ("failed linking extracted file into place: " +
                               std::error_code(err, std::generic_category()).message())));
                }
                (void)::unlink(tmp_path.c_str());
            }
#endif
            tmp_path.clear();
            target_path.clear();
            mtime_unix_seconds.reset();
            mtime_nanoseconds = 0;
            overwrite = false;
            return {};
        }

        void abort() noexcept {
#ifdef _WIN32
            if (handle != INVALID_HANDLE_VALUE) {
                (void)CloseHandle(handle);
                handle = INVALID_HANDLE_VALUE;
            }
            if (!tmp_path.empty()) {
                (void)DeleteFileW(tmp_path.c_str());
                tmp_path.clear();
            }
#else
            if (fd >= 0) {
                (void)::close(fd);
                fd = -1;
            }
            if (!tmp_path.empty()) {
                (void)::unlink(tmp_path.c_str());
                tmp_path.clear();
            }
#endif
            target_path.clear();
            mtime_unix_seconds.reset();
            mtime_nanoseconds = 0;
            overwrite = false;
        }
    } file_sink;

    struct DirMtime {
        std::filesystem::path path;
        std::int64_t unix_sec = 0;
        std::uint32_t nsec = 0;
    };
    std::vector<DirMtime> dir_mtimes;

    std::filesystem::path canon_dest = std::filesystem::weakly_canonical(dest_dir, ec);
    if (ec) {
        return std::unexpected(make_error(ErrorCode::IoError, "failed to canonicalize destination directory: " + ec.message()));
    }

    auto verify_no_reparse_escape = [&](const std::filesystem::path& target) -> VoidResult {
        std::error_code sym_ec;
        const auto rel = target.lexically_relative(dest_dir);
        std::filesystem::path cur = dest_dir;
        for (const auto& part : rel) {
            cur /= part;
#ifdef _WIN32
            const DWORD attrs = GetFileAttributesW(cur.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                const DWORD err = GetLastError();
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                    break;
                }
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed to inspect path attributes (Win32 error " + std::to_string(err) + ")"));
            }
            if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidPath, "refusing to traverse or overwrite Windows reparse point / junction"));
            }
#endif
            const auto st = std::filesystem::symlink_status(cur, sym_ec);
            if (sym_ec) {
                if (sym_ec == std::errc::no_such_file_or_directory || sym_ec == std::errc::not_a_directory) {
                    sym_ec.clear();
                    break;
                }
                return std::unexpected(make_error(
                    ErrorCode::IoError, "failed to stat existing path component: " + sym_ec.message()));
            }
            if (st.type() == std::filesystem::file_type::not_found) {
                // Path component does not exist yet — safe to create below.
                break;
            }
            if (std::filesystem::is_symlink(st)) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidPath, "refusing to traverse or overwrite pre-existing symlink"));
            }
            // Defend against Windows NTFS junctions / mount points / reparse points, which
            // std::filesystem::is_symlink() may report as regular directories on MinGW/MSVC.
            const auto resolved = std::filesystem::canonical(cur, sym_ec);
            if (sym_ec) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidPath, "failed to resolve existing path component: " + sym_ec.message()));
            }
            const auto expected_canon = canon_dest / cur.lexically_relative(dest_dir);
            if (!is_within_root(canon_dest, resolved) || !paths_equal(resolved, expected_canon)) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidPath, "refusing to traverse pre-existing junction or reparse point"));
            }
        }
        return {};
    };

    const auto& lim = reader_->limits();
    auto res = reader_->extract_stream(
        [&](std::size_t, const EntryInfo& e) -> Result<Sink*> {
            if (e.is_link) {
                // Skip symlinks/hardlinks/junctions defensively to avoid link escape attacks.
                return nullptr;
            }
            auto safe = detail::resolve_safe_extract_path(dest_dir, e.name, lim.max_path_bytes, lim.max_path_depth);
            if (!safe) {
                return std::unexpected(safe.error());
            }
            if (auto sym_check = verify_no_reparse_escape(*safe); !sym_check) {
                return std::unexpected(sym_check.error());
            }
            if (e.is_directory) {
                std::error_code dir_ec;
                std::filesystem::create_directories(*safe, dir_ec);
                if (dir_ec) {
                    return std::unexpected(make_error(ErrorCode::IoError, "failed to create directory: " + dir_ec.message()));
                }
                if (options.preserve_mtime && e.mtime_unix_seconds.has_value()) {
                    dir_mtimes.push_back(DirMtime{*safe, *e.mtime_unix_seconds, e.mtime_nanoseconds});
                }
                return nullptr;
            }
            if (auto o = file_sink.open(
                    *safe,
                    options.overwrite_existing,
                    options.preserve_mtime ? e.mtime_unix_seconds : std::nullopt,
                    e.mtime_nanoseconds);
                !o) {
                return std::unexpected(o.error());
            }
            return static_cast<Sink*>(&file_sink);
        },
        [&](std::size_t, const EntryInfo& e) -> VoidResult {
            if (!e.is_directory && !e.is_link) {
                if (auto c = file_sink.commit(); !c) {
                    return c;
                }
            }
            return {};
        },
        options);

    if (!res) {
        file_sink.abort();
        return res;
    }

    if (options.preserve_mtime) {
        std::sort(
            dir_mtimes.begin(),
            dir_mtimes.end(),
            [](const DirMtime& a, const DirMtime& b) {
                return a.path.native().size() > b.path.native().size();
            });
        for (const auto& dm : dir_mtimes) {
            apply_dir_mtime(dm.path, dm.unix_sec, dm.nsec);
        }
    }
    return {};
}

} // namespace unrarun

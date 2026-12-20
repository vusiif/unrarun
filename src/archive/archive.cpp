// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/archive.hpp>

#include "core/safe_path.hpp"
#include "format/format_reader.hpp"
#include "format/rar4/rar4_reader.hpp"
#include "format/rar5/rar5_reader.hpp"
#include "io/volume_set.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>
#include <utility>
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

std::string make_temp_leaf_name(std::uint64_t attempt) {
#ifdef _WIN32
    const auto pid = static_cast<std::uint64_t>(GetCurrentProcessId());
#else
    const auto pid = static_cast<std::uint64_t>(::getpid());
#endif
    const std::uint64_t seq = g_tmp_counter.fetch_add(1u, std::memory_order_relaxed);
    return ".unrarun_tmp_" + std::to_string(pid) + "_" +
           std::to_string(seq) + "_" + std::to_string(attempt);
}

std::filesystem::path normalize_rel_path(const std::filesystem::path& p) {
    std::filesystem::path out;
    for (const auto& part : p) {
        if (!part.empty() && part != ".") {
            out /= part;
        }
    }
    return out;
}

bool is_cancelled_flag(const std::atomic<bool>* cancel_flag) noexcept {
    return cancel_flag != nullptr && cancel_flag->load(std::memory_order_relaxed);
}

bool path_component_may_alias(const std::filesystem::path& comp) noexcept {
#if defined(_WIN32)
    return comp.native().find(L'~') != std::wstring::npos;
#elif defined(__APPLE__)
    for (const char ch : comp.native()) {
        if (static_cast<unsigned char>(ch) >= 0x80u) {
            return true;
        }
    }
    return false;
#else
    (void)comp;
    return false;
#endif
}

#ifdef _WIN32
struct UniqueHandle {
    HANDLE h = INVALID_HANDLE_VALUE;

    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept : h(handle) {}
    ~UniqueHandle() noexcept { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : h(std::exchange(other.h, INVALID_HANDLE_VALUE)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            h = std::exchange(other.h, INVALID_HANDLE_VALUE);
        }
        return *this;
    }

    void reset(HANDLE new_h = INVALID_HANDLE_VALUE) noexcept {
        if (h != INVALID_HANDLE_VALUE) {
            (void)CloseHandle(h);
        }
        h = new_h;
    }

    explicit operator bool() const noexcept { return h != INVALID_HANDLE_VALUE; }
};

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

std::wstring_view strip_trailing_win_sep(std::wstring_view s) noexcept {
    // Keep root prefixes such as "\\?\C:\" intact.
    while (s.size() > 7u && (s.back() == L'\\' || s.back() == L'/')) {
        s.remove_suffix(1u);
    }
    return s;
}

bool win_ordinal_equal(std::wstring_view a, std::wstring_view b) noexcept {
    const auto max_int = static_cast<std::size_t>(std::numeric_limits<int>::max());
    if (a.size() > max_int || b.size() > max_int) {
        return a == b;
    }
    return CompareStringOrdinal(
               a.data(), static_cast<int>(a.size()),
               b.data(), static_cast<int>(b.size()),
               TRUE) == CSTR_EQUAL;
}

bool win_path_starts_with_dir(std::wstring_view candidate, std::wstring_view parent_dir) noexcept {
    const std::wstring_view norm_parent = strip_trailing_win_sep(parent_dir);
    if (candidate.size() <= norm_parent.size()) {
        return false;
    }
    if (!win_ordinal_equal(candidate.substr(0u, norm_parent.size()), norm_parent)) {
        return false;
    }
    if (!norm_parent.empty() && (norm_parent.back() == L'\\' || norm_parent.back() == L'/')) {
        return true;
    }
    return candidate[norm_parent.size()] == L'\\' || candidate[norm_parent.size()] == L'/';
}

std::wstring join_win_final_path(const std::wstring& base, const std::filesystem::path& rel) {
    if (rel.empty() || rel == L".") {
        return base;
    }
    std::wstring out = base;
    for (const auto& part : rel) {
        if (part.empty() || part == L".") {
            continue;
        }
        if (!out.empty() && out.back() != L'\\' && out.back() != L'/') {
            out.push_back(L'\\');
        }
        out += part.native();
    }
    return out;
}

Result<std::wstring> get_final_path_win32(HANDLE h) {
    DWORD needed = GetFinalPathNameByHandleW(h, nullptr, 0u, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0u) {
        const DWORD err = GetLastError();
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "GetFinalPathNameByHandleW failed (Win32 error " + std::to_string(err) + ")"));
    }
    for (int attempt = 0; attempt < 2; ++attempt) {
        std::wstring buf(static_cast<std::size_t>(needed), L'\0');
        const DWORD written = GetFinalPathNameByHandleW(
            h, buf.data(), needed, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (written == 0u) {
            const DWORD err = GetLastError();
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "GetFinalPathNameByHandleW failed (Win32 error " + std::to_string(err) + ")"));
        }
        if (written < needed) {
            buf.resize(static_cast<std::size_t>(written));
            return buf;
        }
        needed = written;
    }
    return std::unexpected(make_error(ErrorCode::IoError, "GetFinalPathNameByHandleW buffer resize failed"));
}

Result<std::pair<UniqueHandle, std::wstring>> open_and_verify_win_dir(
    const std::wstring& full_dir_path,
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_dir,
    DWORD desired_access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES) {
    // Deliberately omit FILE_SHARE_DELETE so concurrent processes cannot rename/replace
    // this directory or any of its ancestors while the handle remains open.
    HANDLE raw = CreateFileW(
        full_dir_path.c_str(),
        desired_access,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to open directory handle (Win32 error " + std::to_string(err) + ")"));
    }
    UniqueHandle h(raw);
    FILE_ATTRIBUTE_TAG_INFO tag_info{};
    if (GetFileInformationByHandleEx(h.h, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) == 0) {
        const DWORD err = GetLastError();
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to inspect directory attributes (Win32 error " + std::to_string(err) + ")"));
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0u) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "path component is not a directory"));
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "refusing to traverse or overwrite Windows reparse point / junction"));
    }
    auto final_path = get_final_path_win32(h.h);
    if (!final_path) {
        return std::unexpected(final_path.error());
    }
    const std::wstring expected_final = join_win_final_path(canon_dest_final, rel_dir);
    if (!win_ordinal_equal(
            strip_trailing_win_sep(*final_path), strip_trailing_win_sep(expected_final))) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "refusing to traverse pre-existing junction or reparse point"));
    }
    if (!rel_dir.empty() && rel_dir != L"." &&
        !win_path_starts_with_dir(*final_path, canon_dest_final)) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "resolved directory escapes destination root"));
    }
    return std::pair<UniqueHandle, std::wstring>{std::move(h), std::move(*final_path)};
}

VoidResult ensure_win_dir_safe(
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_dir,
    std::unordered_set<std::wstring>& verified_dirs,
    bool create_missing) {
    if (rel_dir.empty() || rel_dir == L".") {
        return {};
    }
    std::filesystem::path cur_rel;
    for (const auto& part : rel_dir) {
        if (part.empty() || part == L".") {
            continue;
        }
        if (part == L"..") {
            return std::unexpected(make_error(ErrorCode::InvalidPath, "refusing to traverse parent component"));
        }
        cur_rel /= part;
        const std::wstring key = cur_rel.native();
        if (verified_dirs.contains(key)) {
            continue;
        }
        const std::wstring full = join_win_final_path(canon_dest_final, cur_rel);
        const DWORD attrs = GetFileAttributesW(full.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            const DWORD err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                if (!create_missing) {
                    break;
                }
                if (CreateDirectoryW(full.c_str(), nullptr) == 0) {
                    const DWORD mk_err = GetLastError();
                    if (mk_err != ERROR_ALREADY_EXISTS) {
                        return std::unexpected(make_error(
                            ErrorCode::IoError,
                            "failed to create directory (Win32 error " + std::to_string(mk_err) + ")"));
                    }
                }
            } else {
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed to inspect path attributes (Win32 error " + std::to_string(err) + ")"));
            }
        } else if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
            return std::unexpected(make_error(
                ErrorCode::InvalidPath, "refusing to traverse or overwrite Windows reparse point / junction"));
        } else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0u) {
            return std::unexpected(make_error(
                ErrorCode::InvalidPath, "path component is not a directory"));
        }
        auto verified = open_and_verify_win_dir(full, canon_dest_final, cur_rel);
        if (!verified) {
            return std::unexpected(verified.error());
        }
        verified_dirs.insert(key);
    }
    return {};
}

void apply_dir_mtime_win32(
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_dir,
    std::int64_t unix_sec,
    std::uint32_t nsec) noexcept {
    FILETIME ft{};
    if (!unix_to_filetime(unix_sec, nsec, ft)) {
        return;
    }
    const std::wstring full = join_win_final_path(canon_dest_final, rel_dir);
    auto opened = open_and_verify_win_dir(full, canon_dest_final, rel_dir, FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES);
    if (!opened) {
        return;
    }
    (void)SetFileTime(opened->first.h, nullptr, nullptr, &ft);
}
#else
struct UniqueFd {
    int fd = -1;

    UniqueFd() noexcept = default;
    explicit UniqueFd(int f) noexcept : fd(f) {}
    ~UniqueFd() noexcept { reset(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd(std::exchange(other.fd, -1)) {}
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset();
            fd = std::exchange(other.fd, -1);
        }
        return *this;
    }

    void reset(int new_fd = -1) noexcept {
        if (fd >= 0) {
            (void)::close(fd);
        }
        fd = new_fd;
    }

    explicit operator bool() const noexcept { return fd >= 0; }
};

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

Result<UniqueFd> open_or_create_dir_at(
    int root_fd,
    const std::filesystem::path& rel_dir,
    bool create_missing,
    std::unordered_set<std::string>* verified_dirs = nullptr) {
    const int dup_fd = ::fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        const int err = errno;
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to duplicate destination directory descriptor: " +
                std::error_code(err, std::generic_category()).message()));
    }
    UniqueFd cur(dup_fd);
    std::filesystem::path cur_rel;
    for (const auto& part : rel_dir) {
        if (part.empty() || part == ".") {
            continue;
        }
        if (part == "..") {
            return std::unexpected(make_error(ErrorCode::InvalidPath, "refusing to traverse parent component"));
        }
        cur_rel /= part;
        const std::string comp = part.string();
        int next_fd = ::openat(cur.fd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int err = errno;
            if (err == ENOENT && create_missing) {
                if (::mkdirat(cur.fd, comp.c_str(), 0777) != 0 && errno != EEXIST) {
                    const int mk_err = errno;
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed to create directory: " +
                            std::error_code(mk_err, std::generic_category()).message()));
                }
                next_fd = ::openat(cur.fd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (next_fd < 0) {
                    err = errno;
                }
            }
            if (next_fd < 0) {
                if (err == ELOOP) {
                    return std::unexpected(make_error(
                        ErrorCode::InvalidPath, "refusing to traverse pre-existing symlink"));
                }
                if (err == ENOTDIR) {
                    return std::unexpected(make_error(
                        ErrorCode::InvalidPath, "path component is not a directory"));
                }
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed to open directory component: " +
                        std::error_code(err, std::generic_category()).message()));
            }
        }
        cur.reset(next_fd);
        if (verified_dirs != nullptr) {
            verified_dirs->insert(cur_rel.native());
        }
    }
    return cur;
}

VoidResult verify_existing_rel_posix(
    int root_fd,
    const std::filesystem::path& rel_path,
    bool is_directory,
    std::unordered_set<std::string>& verified_dirs) {
    if (rel_path.empty() || rel_path == ".") {
        return {};
    }
    std::vector<std::filesystem::path> parts;
    for (const auto& part : rel_path) {
        if (!part.empty() && part != ".") {
            if (part == "..") {
                return std::unexpected(make_error(ErrorCode::InvalidPath, "refusing to traverse parent component"));
            }
            parts.push_back(part);
        }
    }
    if (parts.empty()) {
        return {};
    }

    // Find deepest already-verified prefix only when checking the whole chain isn't needed;
    // since we need an open fd to call fstatat on the next unverified component, skip work
    // when the entire directory chain (for dir entries) or parent chain (plus leaf) is cached.
    const std::filesystem::path dir_rel = is_directory ? rel_path : rel_path.parent_path();
    const bool parent_cached = dir_rel.empty() || verified_dirs.contains(dir_rel.native());
    if (is_directory && parent_cached) {
        return {};
    }

    const int dup_fd = ::fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        const int err = errno;
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to duplicate destination directory descriptor: " +
                std::error_code(err, std::generic_category()).message()));
    }
    UniqueFd cur(dup_fd);
    std::filesystem::path cur_rel;
    for (std::size_t idx = 0; idx < parts.size(); ++idx) {
        const bool is_leaf = (idx + 1u == parts.size());
        const std::string comp = parts[idx].string();
        cur_rel /= parts[idx];
        if (is_leaf && !is_directory) {
            struct stat st{};
            if (::fstatat(cur.fd, comp.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
                const int err = errno;
                if (err == ENOENT || err == ENOTDIR) {
                    return {};
                }
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed to stat existing path component: " +
                        std::error_code(err, std::generic_category()).message()));
            }
            if (S_ISLNK(st.st_mode)) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidPath, "refusing to traverse or overwrite pre-existing symlink"));
            }
            return {};
        }

        const int next_fd = ::openat(cur.fd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            const int err = errno;
            if (err == ENOENT) {
                return {};
            }
            if (err == ENOTDIR) {
                struct stat st{};
                if (::fstatat(cur.fd, comp.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
                    return std::unexpected(make_error(
                        ErrorCode::InvalidPath, "refusing to traverse or overwrite pre-existing symlink"));
                }
                return {};
            }
            if (err == ELOOP) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidPath, "refusing to traverse or overwrite pre-existing symlink"));
            }
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed to inspect existing directory component: " +
                    std::error_code(err, std::generic_category()).message()));
        }
        cur.reset(next_fd);
        verified_dirs.insert(cur_rel.native());
    }
    return {};
}

void apply_dir_mtime_at(
    int root_fd,
    const std::filesystem::path& rel_dir,
    std::int64_t unix_sec,
    std::uint32_t nsec) noexcept {
    auto opened = open_or_create_dir_at(root_fd, rel_dir, /*create_missing=*/false);
    if (!opened) {
        return;
    }
    apply_mtime_fd(opened->fd, unix_sec, nsec);
}
#endif

int path_component_compare(const std::filesystem::path& a, const std::filesystem::path& b) {
#if defined(_WIN32)
    const std::wstring& sa = a.native();
    const std::wstring& sb = b.native();
    const auto max_int = static_cast<std::size_t>(std::numeric_limits<int>::max());
    if (sa.size() > max_int || sb.size() > max_int) {
        const int cmp = sa.compare(sb);
        return (cmp < 0) ? -1 : ((cmp > 0) ? 1 : 0);
    }
    const int rc = CompareStringOrdinal(
        sa.data(), static_cast<int>(sa.size()),
        sb.data(), static_cast<int>(sb.size()),
        TRUE);
    if (rc == CSTR_LESS_THAN) {
        return -1;
    }
    if (rc == CSTR_GREATER_THAN) {
        return 1;
    }
    return 0;
#elif defined(__APPLE__)
    const std::string& sa = a.native();
    const std::string& sb = b.native();
    const std::size_t min_len = std::min(sa.size(), sb.size());
    for (std::size_t i = 0; i < min_len; ++i) {
        const auto ca = static_cast<unsigned char>(sa[i]);
        const auto cb = static_cast<unsigned char>(sb[i]);
        const auto la = (ca >= 'A' && ca <= 'Z') ? static_cast<unsigned char>(ca - 'A' + 'a') : ca;
        const auto lb = (cb >= 'A' && cb <= 'Z') ? static_cast<unsigned char>(cb - 'A' + 'a') : cb;
        if (la != lb) {
            return (la < lb) ? -1 : 1;
        }
    }
    if (sa.size() == sb.size()) {
        return 0;
    }
    return (sa.size() < sb.size()) ? -1 : 1;
#else
    const int cmp = a.native().compare(b.native());
    return (cmp < 0) ? -1 : ((cmp > 0) ? 1 : 0);
#endif
}

int paths_compare(const std::filesystem::path& a, const std::filesystem::path& b) {
    auto ia = a.begin();
    auto ib = b.begin();
    for (; ia != a.end() && ib != b.end(); ++ia, ++ib) {
        const int cmp = path_component_compare(*ia, *ib);
        if (cmp != 0) {
            return cmp;
        }
    }
    if (ia == a.end() && ib == b.end()) {
        return 0;
    }
    return (ia == a.end()) ? -1 : 1;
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
    };

    ExtractOptions test_opts = options;
    test_opts.verify_checksum = true;
    if (detail::resolve_worker_threads(test_opts.threads) > 1u) {
        return reader_->extract_parallel(
            [](std::size_t, const EntryInfo& e) -> Result<std::optional<detail::ParallelSinkLease>> {
                if (e.is_directory || e.is_link) {
                    return std::optional<detail::ParallelSinkLease>{std::nullopt};
                }
                detail::ParallelSinkLease lease;
                lease.sink = std::make_unique<NullSink>();
                lease.commit = []() -> VoidResult { return {}; };
                lease.abort = []() noexcept {};
                return std::optional<detail::ParallelSinkLease>{std::move(lease)};
            },
            test_opts);
    }

    NullSink null_sink;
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

#ifdef _WIN32
    HANDLE raw_dest = CreateFileW(
        dest_dir.c_str(),
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (raw_dest == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to open destination directory handle (Win32 error " + std::to_string(err) + ")"));
    }
    UniqueHandle dest_dir_handle(raw_dest);
    auto canon_dest_res = get_final_path_win32(dest_dir_handle.h);
    if (!canon_dest_res) {
        return std::unexpected(canon_dest_res.error());
    }
    const std::wstring canon_dest_final = *canon_dest_res;
#else
    const int raw_dest_fd = ::open(dest_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (raw_dest_fd < 0) {
        const int err = errno;
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to open destination directory descriptor: " +
                std::error_code(err, std::generic_category()).message()));
    }
    UniqueFd dest_dir_fd(raw_dest_fd);
#endif

    struct DiskFileSink final : Sink {
#ifdef _WIN32
        UniqueHandle parent_handle;
        HANDLE handle = INVALID_HANDLE_VALUE;
        std::wstring target_final_path;
        std::wstring tmp_final_path;
#else
        UniqueFd parent_fd;
        int fd = -1;
        std::string target_leaf;
        std::string tmp_leaf;
#endif
        bool overwrite = false;
        std::optional<std::int64_t> mtime_unix_seconds;
        std::uint32_t mtime_nanoseconds = 0;

        ~DiskFileSink() override {
            abort();
        }

        VoidResult open(
#ifdef _WIN32
            const std::wstring& root_final_path,
#else
            int root_fd,
#endif
            const std::filesystem::path& rel_target,
            bool allow_overwrite,
            std::optional<std::int64_t> mtime_sec,
            std::uint32_t mtime_nsec,
            bool ensure_parent_dir = true) {
            abort();

            const std::filesystem::path rel_parent = normalize_rel_path(rel_target.parent_path());
            const std::filesystem::path leaf_path = rel_target.filename();
            if (leaf_path.empty() || leaf_path == "." || leaf_path == "..") {
                return std::unexpected(make_error(ErrorCode::InvalidPath, "invalid target filename"));
            }

            constexpr std::uint64_t kMaxAttempts = 64;
#ifdef _WIN32
            if (ensure_parent_dir && !rel_parent.empty()) {
                std::unordered_set<std::wstring> local_verified;
                if (auto mk = ensure_win_dir_safe(root_final_path, rel_parent, local_verified, true); !mk) {
                    return mk;
                }
            }
            const std::wstring parent_lookup = join_win_final_path(root_final_path, rel_parent);
            auto opened_parent = open_and_verify_win_dir(parent_lookup, root_final_path, rel_parent);
            if (!opened_parent) {
                return std::unexpected(opened_parent.error());
            }
            const std::wstring parent_final = std::move(opened_parent->second);
            const std::wstring full_target = join_win_final_path(parent_final, leaf_path);

            const DWORD existing_attrs = GetFileAttributesW(full_target.c_str());
            if (existing_attrs != INVALID_FILE_ATTRIBUTES) {
                if ((existing_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
                    return std::unexpected(make_error(
                        ErrorCode::InvalidPath, "refusing to overwrite Windows reparse point / junction"));
                }
                if (!allow_overwrite) {
                    return std::unexpected(make_error(ErrorCode::IoError, "destination file already exists"));
                }
            } else {
                const DWORD attr_err = GetLastError();
                if (attr_err != ERROR_FILE_NOT_FOUND && attr_err != ERROR_PATH_NOT_FOUND) {
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed to check destination file (Win32 error " + std::to_string(attr_err) + ")"));
                }
            }

            for (std::uint64_t attempt = 0; attempt < kMaxAttempts; ++attempt) {
                const std::string leaf_tmp = make_temp_leaf_name(attempt);
                const std::wstring candidate = join_win_final_path(parent_final, std::filesystem::path(leaf_tmp));
                HANDLE h = CreateFileW(
                    candidate.c_str(),
                    DELETE | GENERIC_WRITE,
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
                auto tmp_final = get_final_path_win32(h);
                if (!tmp_final || !win_path_starts_with_dir(*tmp_final, parent_final)) {
                    FILE_DISPOSITION_INFO disp{TRUE};
                    (void)SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
                    (void)CloseHandle(h);
                    (void)DeleteFileW(candidate.c_str());
                    return std::unexpected(
                        tmp_final ? make_error(ErrorCode::InvalidPath, "temporary file escaped parent directory")
                                  : tmp_final.error());
                }
                parent_handle = std::move(opened_parent->first);
                handle = h;
                target_final_path = full_target;
                tmp_final_path = std::move(*tmp_final);
                overwrite = allow_overwrite;
                mtime_unix_seconds = mtime_sec;
                mtime_nanoseconds = mtime_nsec;
                return {};
            }
#else
            auto opened_parent = open_or_create_dir_at(root_fd, rel_parent, ensure_parent_dir);
            if (!opened_parent) {
                return std::unexpected(opened_parent.error());
            }
            const std::string leaf_str = leaf_path.string();
            struct stat st{};
            if (::fstatat(opened_parent->fd, leaf_str.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (S_ISLNK(st.st_mode)) {
                    return std::unexpected(make_error(
                        ErrorCode::InvalidPath, "refusing to overwrite pre-existing symlink"));
                }
                if (!allow_overwrite) {
                    return std::unexpected(make_error(ErrorCode::IoError, "destination file already exists"));
                }
            } else {
                const int err = errno;
                if (err != ENOENT) {
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed to check destination file: " +
                            std::error_code(err, std::generic_category()).message()));
                }
            }

            for (std::uint64_t attempt = 0; attempt < kMaxAttempts; ++attempt) {
                std::string candidate = make_temp_leaf_name(attempt);
                const int new_fd = ::openat(
                    opened_parent->fd,
                    candidate.c_str(),
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0666);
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
                parent_fd = std::move(*opened_parent);
                fd = new_fd;
                target_leaf = leaf_str;
                tmp_leaf = std::move(candidate);
                overwrite = allow_overwrite;
                mtime_unix_seconds = mtime_sec;
                mtime_nanoseconds = mtime_nsec;
                return {};
            }
#endif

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
            if (handle == INVALID_HANDLE_VALUE || !parent_handle) {
                abort();
                return std::unexpected(make_error(ErrorCode::IoError, "temp file handle is not open"));
            }
            if (mtime_unix_seconds.has_value()) {
                apply_mtime_handle(handle, *mtime_unix_seconds, mtime_nanoseconds);
            }
            const std::size_t name_bytes = target_final_path.size() * sizeof(wchar_t);
            if (name_bytes > static_cast<std::size_t>(std::numeric_limits<DWORD>::max()) -
                                 offsetof(FILE_RENAME_INFO, FileName)) {
                abort();
                return std::unexpected(make_error(ErrorCode::InvalidPath, "target path too long for rename"));
            }
            const std::size_t total_bytes = offsetof(FILE_RENAME_INFO, FileName) + name_bytes;
            const std::size_t alloc_bytes = total_bytes + sizeof(wchar_t);
            const std::size_t word_count = (alloc_bytes + sizeof(std::uint64_t) - 1u) / sizeof(std::uint64_t);
            std::vector<std::uint64_t> rename_buf(word_count, 0u);
            auto* rename_info = reinterpret_cast<FILE_RENAME_INFO*>(rename_buf.data());
            rename_info->ReplaceIfExists = overwrite ? TRUE : FALSE;
            rename_info->RootDirectory = nullptr;
            rename_info->FileNameLength = static_cast<DWORD>(name_bytes);
            std::memcpy(rename_info->FileName, target_final_path.data(), name_bytes);

            // Rename while `handle` is still open and `parent_handle` is pinned without FILE_SHARE_DELETE.
            if (SetFileInformationByHandle(
                    handle,
                    FileRenameInfo,
                    rename_info,
                    static_cast<DWORD>(total_bytes)) == 0) {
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
            tmp_final_path.clear();
            const BOOL close_ok = CloseHandle(handle);
            const DWORD close_err = (close_ok == 0) ? GetLastError() : 0u;
            handle = INVALID_HANDLE_VALUE;
            parent_handle.reset();
            if (close_ok == 0) {
                abort();
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed closing extracted file (Win32 error " + std::to_string(close_err) + ")"));
            }
            target_final_path.clear();
#else
            if (fd < 0 || !parent_fd) {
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
                if (::renameat(parent_fd.fd, tmp_leaf.c_str(), parent_fd.fd, target_leaf.c_str()) != 0) {
                    const int err = errno;
                    abort();
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        "failed moving extracted file into place: " +
                            std::error_code(err, std::generic_category()).message()));
                }
            } else {
                if (::linkat(parent_fd.fd, tmp_leaf.c_str(), parent_fd.fd, target_leaf.c_str(), 0) != 0) {
                    const int err = errno;
                    abort();
                    return std::unexpected(make_error(
                        ErrorCode::IoError,
                        (err == EEXIST)
                            ? "destination file already exists"
                            : ("failed linking extracted file into place: " +
                               std::error_code(err, std::generic_category()).message())));
                }
                (void)::unlinkat(parent_fd.fd, tmp_leaf.c_str(), 0);
            }
            tmp_leaf.clear();
            target_leaf.clear();
            parent_fd.reset();
#endif
            mtime_unix_seconds.reset();
            mtime_nanoseconds = 0;
            overwrite = false;
            return {};
        }

        void abort() noexcept {
#ifdef _WIN32
            bool need_delete_by_path = !tmp_final_path.empty();
            if (handle != INVALID_HANDLE_VALUE) {
                if (need_delete_by_path) {
                    FILE_DISPOSITION_INFO disp{TRUE};
                    if (SetFileInformationByHandle(handle, FileDispositionInfo, &disp, sizeof(disp)) != 0) {
                        need_delete_by_path = false;
                    }
                }
                (void)CloseHandle(handle);
                handle = INVALID_HANDLE_VALUE;
            }
            if (need_delete_by_path) {
                (void)DeleteFileW(tmp_final_path.c_str());
            }
            tmp_final_path.clear();
            target_final_path.clear();
            parent_handle.reset();
#else
            if (fd >= 0) {
                (void)::close(fd);
                fd = -1;
            }
            if (parent_fd && !tmp_leaf.empty()) {
                (void)::unlinkat(parent_fd.fd, tmp_leaf.c_str(), 0);
            }
            tmp_leaf.clear();
            target_leaf.clear();
            parent_fd.reset();
#endif
            mtime_unix_seconds.reset();
            mtime_nanoseconds = 0;
            overwrite = false;
        }
    };

    struct DirMtime {
        std::filesystem::path rel_path;
        std::int64_t unix_sec = 0;
        std::uint32_t nsec = 0;
    };
    std::vector<DirMtime> dir_mtimes;

    const auto& lim = reader_->limits();

    auto finalize_dir_mtimes = [&]() {
        if (!options.preserve_mtime) {
            return;
        }
        std::stable_sort(
            dir_mtimes.begin(),
            dir_mtimes.end(),
            [](const DirMtime& a, const DirMtime& b) {
                return a.rel_path.native().size() > b.rel_path.native().size();
            });
        for (const auto& dm : dir_mtimes) {
#ifdef _WIN32
            apply_dir_mtime_win32(canon_dest_final, dm.rel_path, dm.unix_sec, dm.nsec);
#else
            apply_dir_mtime_at(dest_dir_fd.fd, dm.rel_path, dm.unix_sec, dm.nsec);
#endif
        }
    };

#ifdef _WIN32
    std::unordered_set<std::wstring> verified_existing_dirs;
    std::unordered_set<std::wstring> verified_created_dirs;
#else
    std::unordered_set<std::string> verified_existing_dirs;
    std::unordered_set<std::string> verified_created_dirs;
#endif

    if (detail::resolve_worker_threads(options.threads) > 1u) {
        if (is_cancelled_flag(options.cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
        }

        const auto all_entries = reader_->entries();
        std::vector<std::filesystem::path> rel_paths(all_entries.size());

        struct PathClaim {
            std::filesystem::path path;
            bool is_dir = false;
        };
        std::vector<PathClaim> path_claims;
        path_claims.reserve(all_entries.size());
        bool has_collision = false;

        for (std::size_t i = 0; i < all_entries.size(); ++i) {
            if (is_cancelled_flag(options.cancel_flag)) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }
            const auto& e = all_entries[i];
            if (e.is_link) {
                continue;
            }
            auto safe = detail::resolve_safe_extract_path(
                dest_dir, e.name, lim.max_path_bytes, lim.max_path_depth);
            if (!safe) {
                return std::unexpected(safe.error());
            }
            const std::filesystem::path rel = normalize_rel_path(safe->lexically_relative(dest_dir));
#ifdef _WIN32
            const std::filesystem::path check_dir =
                e.is_directory ? rel : normalize_rel_path(rel.parent_path());
            if (auto sym_check = ensure_win_dir_safe(
                    canon_dest_final, check_dir, verified_existing_dirs, /*create_missing=*/false);
                !sym_check) {
                return std::unexpected(sym_check.error());
            }
            if (!e.is_directory && !rel.empty()) {
                const std::wstring leaf_full = join_win_final_path(canon_dest_final, rel);
                const DWORD attrs = GetFileAttributesW(leaf_full.c_str());
                if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
                    return std::unexpected(make_error(
                        ErrorCode::InvalidPath,
                        "refusing to traverse or overwrite Windows reparse point / junction"));
                }
            }
#else
            if (auto sym_check = verify_existing_rel_posix(
                    dest_dir_fd.fd, rel, e.is_directory, verified_existing_dirs);
                !sym_check) {
                return std::unexpected(sym_check.error());
            }
#endif

            std::filesystem::path cur_rel;
            std::vector<std::filesystem::path> parts;
            for (const auto& part : rel) {
                if (!part.empty() && part != ".") {
                    parts.push_back(part);
                }
            }
            for (std::size_t k = 0; k < parts.size(); ++k) {
                if (path_component_may_alias(parts[k])) {
                    has_collision = true;
                }
                cur_rel /= parts[k];
                const bool is_leaf = (k + 1u == parts.size());
                path_claims.push_back(PathClaim{cur_rel, is_leaf ? e.is_directory : true});
            }

            rel_paths[i] = rel;
        }

        if (!has_collision) {
            std::sort(
                path_claims.begin(),
                path_claims.end(),
                [](const PathClaim& a, const PathClaim& b) {
                    return paths_compare(a.path, b.path) < 0;
                });

            for (std::size_t k = 1; k < path_claims.size(); ++k) {
                if (paths_compare(path_claims[k - 1].path, path_claims[k].path) == 0 &&
                    (!path_claims[k - 1].is_dir || !path_claims[k].is_dir)) {
                    has_collision = true;
                    break;
                }
            }
        }

        if (!has_collision) {
            // R-8: Verify password and known header budgets BEFORE creating any directories.
            if (reader_->needs_password()) {
                if (auto pv = reader_->verify_password(options.cancel_flag); !pv) {
                    return pv;
                }
            }

            std::uint64_t cumulative_unpacked = 0u;
            for (const auto& e : all_entries) {
                if (is_cancelled_flag(options.cancel_flag)) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                if (e.is_directory || e.is_link || e.size_unknown) {
                    continue;
                }
                if (lim.max_entry_unpacked_bytes > 0u && e.unpacked_size > lim.max_entry_unpacked_bytes) {
                    return std::unexpected(make_error(
                        ErrorCode::LimitExceeded, "entry unpacked size exceeds max_entry_unpacked_bytes"));
                }
                if (lim.max_total_unpacked_bytes > 0u) {
                    if (e.unpacked_size > lim.max_total_unpacked_bytes - cumulative_unpacked) {
                        return std::unexpected(make_error(
                            ErrorCode::LimitExceeded, "total unpacked size exceeds max_total_unpacked_bytes"));
                    }
                    cumulative_unpacked += e.unpacked_size;
                }
            }

            for (std::size_t i = 0; i < all_entries.size(); ++i) {
                if (is_cancelled_flag(options.cancel_flag)) {
                    return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
                }
                const auto& e = all_entries[i];
                if (e.is_link) {
                    continue;
                }
                const auto& rel = rel_paths[i];
                const std::filesystem::path dir_rel =
                    e.is_directory ? rel : normalize_rel_path(rel.parent_path());
                if (!dir_rel.empty() && !verified_created_dirs.contains(dir_rel.native())) {
#ifdef _WIN32
                    if (auto mk = ensure_win_dir_safe(
                            canon_dest_final, dir_rel, verified_created_dirs, /*create_missing=*/true);
                        !mk) {
                        return mk;
                    }
#else
                    auto mk = open_or_create_dir_at(
                        dest_dir_fd.fd, dir_rel, /*create_missing=*/true, &verified_created_dirs);
                    if (!mk) {
                        return std::unexpected(mk.error());
                    }
#endif
                }
                if (e.is_directory && options.preserve_mtime && e.mtime_unix_seconds.has_value()) {
                    dir_mtimes.push_back(DirMtime{rel, *e.mtime_unix_seconds, e.mtime_nanoseconds});
                }
            }

            struct ForwardingDiskSink final : Sink {
                std::shared_ptr<DiskFileSink> inner;
                explicit ForwardingDiskSink(std::shared_ptr<DiskFileSink> s) noexcept
                    : inner(std::move(s)) {}
                VoidResult write(std::span<const std::byte> data) override {
                    return inner->write(data);
                }
            };

            auto par_res = reader_->extract_parallel(
                [&](std::size_t idx, const EntryInfo& e) -> Result<std::optional<detail::ParallelSinkLease>> {
                    if (e.is_directory || e.is_link) {
                        return std::optional<detail::ParallelSinkLease>{std::nullopt};
                    }
                    auto disk = std::make_shared<DiskFileSink>();
                    if (auto o = disk->open(
#ifdef _WIN32
                            canon_dest_final,
#else
                            dest_dir_fd.fd,
#endif
                            rel_paths[idx],
                            options.overwrite_existing,
                            options.preserve_mtime ? e.mtime_unix_seconds : std::nullopt,
                            e.mtime_nanoseconds,
                            /*ensure_parent_dir=*/false);
                        !o) {
                        return std::unexpected(o.error());
                    }
                    detail::ParallelSinkLease lease;
                    lease.sink = std::make_unique<ForwardingDiskSink>(disk);
                    lease.commit = [disk]() -> VoidResult { return disk->commit(); };
                    lease.abort = [disk]() noexcept { disk->abort(); };
                    return std::optional<detail::ParallelSinkLease>{std::move(lease)};
                },
                options);
            if (!par_res) {
                return par_res;
            }

            finalize_dir_mtimes();
            return {};
        }
    }

    DiskFileSink file_sink;
    auto res = reader_->extract_stream(
        [&](std::size_t, const EntryInfo& e) -> Result<Sink*> {
            if (is_cancelled_flag(options.cancel_flag)) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "operation cancelled"));
            }
            if (e.is_link) {
                // Skip symlinks/hardlinks/junctions defensively to avoid link escape attacks.
                return nullptr;
            }
            auto safe = detail::resolve_safe_extract_path(dest_dir, e.name, lim.max_path_bytes, lim.max_path_depth);
            if (!safe) {
                return std::unexpected(safe.error());
            }
            const std::filesystem::path rel = normalize_rel_path(safe->lexically_relative(dest_dir));
            if (e.is_directory) {
#ifdef _WIN32
                if (auto mk = ensure_win_dir_safe(
                        canon_dest_final, rel, verified_created_dirs, /*create_missing=*/true);
                    !mk) {
                    return std::unexpected(mk.error());
                }
#else
                auto mk = open_or_create_dir_at(
                    dest_dir_fd.fd, rel, /*create_missing=*/true, &verified_created_dirs);
                if (!mk) {
                    return std::unexpected(mk.error());
                }
#endif
                if (options.preserve_mtime && e.mtime_unix_seconds.has_value()) {
                    dir_mtimes.push_back(DirMtime{rel, *e.mtime_unix_seconds, e.mtime_nanoseconds});
                }
                return nullptr;
            }
            if (auto o = file_sink.open(
#ifdef _WIN32
                    canon_dest_final,
#else
                    dest_dir_fd.fd,
#endif
                    rel,
                    options.overwrite_existing,
                    options.preserve_mtime ? e.mtime_unix_seconds : std::nullopt,
                    e.mtime_nanoseconds,
                    /*ensure_parent_dir=*/true);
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

    finalize_dir_mtimes();
    return {};
}

} // namespace unrarun

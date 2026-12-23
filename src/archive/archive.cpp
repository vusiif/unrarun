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
#include <cstdio>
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
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/vfs.h>
#endif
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
    // On Linux, case-insensitive / casefolded destination filesystems are detected
    // in extract_all() via FS_IOC_GETFLAGS and fstatfs(), which disables parallel extraction.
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

struct NtUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct NtObjectAttributes {
    ULONG Length;
    HANDLE RootDirectory;
    NtUnicodeString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

struct NtIoStatusBlock {
    union {
        LONG status;
        PVOID pointer;
    } u;
    ULONG_PTR Information;
};

using NtCreateFileFn = LONG(NTAPI*)(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    NtObjectAttributes* ObjectAttributes,
    NtIoStatusBlock* IoStatusBlock,
    PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    PVOID EaBuffer,
    ULONG EaLength);

NtCreateFileFn resolve_nt_create_file() noexcept {
    static const NtCreateFileFn fn = []() noexcept -> NtCreateFileFn {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll == nullptr) {
            return nullptr;
        }
        FARPROC proc = GetProcAddress(ntdll, "NtCreateFile");
        if (proc == nullptr) {
            return nullptr;
        }
        NtCreateFileFn typed = nullptr;
        static_assert(sizeof(typed) == sizeof(proc));
        std::memcpy(&typed, &proc, sizeof(typed));
        return typed;
    }();
    return fn;
}

constexpr LONG kStatusObjectNameInvalid = static_cast<LONG>(0xC0000033u);
constexpr LONG kStatusObjectNameNotFound = static_cast<LONG>(0xC0000034u);
constexpr LONG kStatusObjectPathNotFound = static_cast<LONG>(0xC000003Au);
constexpr LONG kStatusFileIsADirectory = static_cast<LONG>(0xC00000BAu);
constexpr LONG kStatusNotADirectory = static_cast<LONG>(0xC0000103u);
constexpr ULONG kObjCaseInsensitive = 0x00000040UL;
constexpr ULONG kFileOpen = 0x00000001UL;
constexpr ULONG kFileOpenIf = 0x00000003UL;
constexpr ULONG kFileDirectoryFile = 0x00000001UL;
constexpr ULONG kFileSynchronousIoNonalert = 0x00000020UL;
constexpr ULONG kFileNonDirectoryFile = 0x00000040UL;
constexpr ULONG kFileOpenForBackupIntent = 0x00004000UL;
constexpr ULONG kFileOpenReparsePoint = 0x00200000UL;

bool is_single_win_component(std::wstring_view comp) noexcept {
    if (comp.empty() || comp == L"." || comp == L"..") {
        return false;
    }
    if (comp.size() > static_cast<std::size_t>(std::numeric_limits<USHORT>::max()) / sizeof(wchar_t)) {
        return false;
    }
    for (const wchar_t ch : comp) {
        if (ch == L'\\' || ch == L'/' || ch == L'\0') {
            return false;
        }
    }
    return true;
}

std::string format_nt_status(LONG status) {
    char buf[16]{};
    (void)std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(static_cast<std::uint32_t>(status)));
    return std::string(buf);
}

Result<std::wstring> verify_win_dir_handle(
    HANDLE h,
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_dir,
    bool verify_final_path) {
    FILE_ATTRIBUTE_TAG_INFO tag_info{};
    if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) == 0) {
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
    if (!verify_final_path) {
        return std::wstring{};
    }
    auto final_path = get_final_path_win32(h);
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
    return std::move(*final_path);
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
    auto final_path = verify_win_dir_handle(h.h, canon_dest_final, rel_dir, /*verify_final_path=*/true);
    if (!final_path) {
        return std::unexpected(final_path.error());
    }
    return std::pair<UniqueHandle, std::wstring>{std::move(h), std::move(*final_path)};
}

Result<std::optional<UniqueHandle>> open_win_dir_component_nt(
    HANDLE parent_h,
    std::wstring_view component,
    ACCESS_MASK desired_access,
    bool create_missing) {
    if (!is_single_win_component(component)) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "invalid path component"));
    }
    const NtCreateFileFn nt_create_file = resolve_nt_create_file();
    if (nt_create_file == nullptr) {
        return std::unexpected(make_error(
            ErrorCode::IoError, "failed to resolve ntdll!NtCreateFile for safe directory traversal"));
    }

    const auto byte_len = static_cast<USHORT>(component.size() * sizeof(wchar_t));
    NtUnicodeString us{};
    us.Length = byte_len;
    us.MaximumLength = byte_len;
    us.Buffer = const_cast<PWSTR>(component.data());

    NtObjectAttributes oa{};
    oa.Length = static_cast<ULONG>(sizeof(oa));
    oa.RootDirectory = parent_h;
    oa.ObjectName = &us;
    oa.Attributes = kObjCaseInsensitive;

    NtIoStatusBlock iosb{};
    HANDLE raw = INVALID_HANDLE_VALUE;
    // Open/create strictly relative to the pinned parent handle (no FILE_SHARE_DELETE)
    // and never follow reparse points.
    const LONG status = nt_create_file(
        &raw,
        desired_access,
        &oa,
        &iosb,
        nullptr,
        FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        create_missing ? kFileOpenIf : kFileOpen,
        kFileDirectoryFile | kFileOpenReparsePoint | kFileOpenForBackupIntent,
        nullptr,
        0u);
    if (status < 0) {
        if (status == kStatusObjectNameNotFound || status == kStatusObjectPathNotFound) {
            return std::optional<UniqueHandle>{std::nullopt};
        }
        if (status == kStatusNotADirectory) {
            return std::unexpected(make_error(ErrorCode::InvalidPath, "path component is not a directory"));
        }
        if (status == kStatusObjectNameInvalid) {
            return std::unexpected(make_error(ErrorCode::InvalidPath, "invalid path component"));
        }
        return std::unexpected(make_error(
            ErrorCode::IoError,
            (create_missing ? "failed to create or open directory (NTSTATUS "
                            : "failed to open directory handle (NTSTATUS ") +
                format_nt_status(status) + ")"));
    }
    if (raw == nullptr || raw == INVALID_HANDLE_VALUE) {
        return std::unexpected(make_error(ErrorCode::IoError, "NtCreateFile returned invalid handle"));
    }
    return std::optional<UniqueHandle>{UniqueHandle(raw)};
}

VoidResult check_win_leaf_not_reparse(
    HANDLE parent_h,
    std::wstring_view leaf,
    bool require_absent) {
    if (!is_single_win_component(leaf)) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "invalid target filename"));
    }
    const NtCreateFileFn nt_create_file = resolve_nt_create_file();
    if (nt_create_file == nullptr) {
        return std::unexpected(make_error(
            ErrorCode::IoError, "failed to resolve ntdll!NtCreateFile for safe leaf inspection"));
    }

    const auto byte_len = static_cast<USHORT>(leaf.size() * sizeof(wchar_t));
    NtUnicodeString us{};
    us.Length = byte_len;
    us.MaximumLength = byte_len;
    us.Buffer = const_cast<PWSTR>(leaf.data());

    NtObjectAttributes oa{};
    oa.Length = static_cast<ULONG>(sizeof(oa));
    oa.RootDirectory = parent_h;
    oa.ObjectName = &us;
    oa.Attributes = kObjCaseInsensitive;

    NtIoStatusBlock iosb{};
    HANDLE raw = INVALID_HANDLE_VALUE;
    const LONG status = nt_create_file(
        &raw,
        FILE_READ_ATTRIBUTES,
        &oa,
        &iosb,
        nullptr,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        kFileOpen,
        kFileOpenReparsePoint | kFileOpenForBackupIntent,
        nullptr,
        0u);
    if (status < 0) {
        if (status == kStatusObjectNameNotFound || status == kStatusObjectPathNotFound) {
            return {};
        }
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to check destination file (NTSTATUS " + format_nt_status(status) + ")"));
    }
    UniqueHandle h(raw);
    FILE_ATTRIBUTE_TAG_INFO tag_info{};
    if (GetFileInformationByHandleEx(h.h, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) == 0) {
        const DWORD err = GetLastError();
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to inspect destination file attributes (Win32 error " + std::to_string(err) + ")"));
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "refusing to traverse or overwrite Windows reparse point / junction"));
    }
    if (require_absent) {
        return std::unexpected(make_error(ErrorCode::IoError, "destination file already exists"));
    }
    return {};
}

Result<std::optional<std::pair<UniqueHandle, std::wstring>>> open_win_dir_relative(
    HANDLE root_dir_handle,
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_dir,
    ACCESS_MASK leaf_access,
    bool create_missing,
    bool stop_on_missing,
    std::unordered_set<std::wstring>* verified_dirs) {
    std::vector<std::filesystem::path> parts;
    for (const auto& part : rel_dir) {
        if (part.empty() || part == L".") {
            continue;
        }
        if (part == L"..") {
            return std::unexpected(make_error(ErrorCode::InvalidPath, "refusing to traverse parent component"));
        }
        parts.push_back(part);
    }

    if (parts.empty()) {
        if (leaf_access != (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)) {
            auto opened = open_and_verify_win_dir(canon_dest_final, canon_dest_final, {}, leaf_access);
            if (!opened) {
                return std::unexpected(opened.error());
            }
            return std::optional<std::pair<UniqueHandle, std::wstring>>{std::move(*opened)};
        }
        HANDLE dup = INVALID_HANDLE_VALUE;
        if (DuplicateHandle(
                GetCurrentProcess(),
                root_dir_handle,
                GetCurrentProcess(),
                &dup,
                0u,
                FALSE,
                DUPLICATE_SAME_ACCESS) == 0) {
            const DWORD err = GetLastError();
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed to duplicate destination directory handle (Win32 error " + std::to_string(err) + ")"));
        }
        return std::optional<std::pair<UniqueHandle, std::wstring>>{
            std::pair<UniqueHandle, std::wstring>{UniqueHandle(dup), canon_dest_final}};
    }

    HANDLE dup_root = INVALID_HANDLE_VALUE;
    if (DuplicateHandle(
            GetCurrentProcess(),
            root_dir_handle,
            GetCurrentProcess(),
            &dup_root,
            0u,
            FALSE,
            DUPLICATE_SAME_ACCESS) == 0) {
        const DWORD err = GetLastError();
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to duplicate destination directory handle (Win32 error " + std::to_string(err) + ")"));
    }
    UniqueHandle cur(dup_root);
    std::filesystem::path cur_rel;
    std::wstring last_final;

    for (std::size_t idx = 0; idx < parts.size(); ++idx) {
        const bool is_leaf = (idx + 1u == parts.size());
        cur_rel /= parts[idx];
        const std::wstring key = cur_rel.native();
        const ACCESS_MASK access = is_leaf ? leaf_access : (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES);

        // Keep `cur` open without FILE_SHARE_DELETE until `next` is opened and verified.
        auto next_opt = open_win_dir_component_nt(cur.h, parts[idx].native(), access, create_missing);
        if (!next_opt) {
            return std::unexpected(next_opt.error());
        }
        if (!next_opt->has_value()) {
            if (stop_on_missing) {
                return std::optional<std::pair<UniqueHandle, std::wstring>>{std::nullopt};
            }
            return std::unexpected(make_error(ErrorCode::IoError, "directory component not found"));
        }
        UniqueHandle next = std::move(**next_opt);
        const bool need_final_check = is_leaf || verified_dirs == nullptr || !verified_dirs->contains(key);
        auto verified_final = verify_win_dir_handle(next.h, canon_dest_final, cur_rel, need_final_check);
        if (!verified_final) {
            return std::unexpected(verified_final.error());
        }
        if (verified_dirs != nullptr) {
            verified_dirs->insert(key);
        }
        last_final = std::move(*verified_final);
        cur = std::move(next);
    }

    return std::optional<std::pair<UniqueHandle, std::wstring>>{
        std::pair<UniqueHandle, std::wstring>{std::move(cur), std::move(last_final)}};
}

VoidResult ensure_win_dir_safe(
    HANDLE root_dir_handle,
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_dir,
    std::unordered_set<std::wstring>& verified_dirs,
    bool create_missing) {
    if (rel_dir.empty() || rel_dir == L".") {
        return {};
    }
    auto opened = open_win_dir_relative(
        root_dir_handle,
        canon_dest_final,
        rel_dir,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        create_missing,
        /*stop_on_missing=*/!create_missing,
        &verified_dirs);
    if (!opened) {
        return std::unexpected(opened.error());
    }
    return {};
}

void apply_dir_mtime_win32(
    HANDLE root_dir_handle,
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_dir,
    std::int64_t unix_sec,
    std::uint32_t nsec) noexcept {
    FILETIME ft{};
    if (!unix_to_filetime(unix_sec, nsec, ft)) {
        return;
    }
    auto opened = open_win_dir_relative(
        root_dir_handle,
        canon_dest_final,
        rel_dir,
        FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES,
        /*create_missing=*/false,
        /*stop_on_missing=*/true,
        nullptr);
    if (!opened || !opened->has_value()) {
        return;
    }
    (void)SetFileTime((*opened)->first.h, nullptr, nullptr, &ft);
}

class HandleReadStream final : public SeekableStream {
public:
    explicit HandleReadStream(UniqueHandle handle) noexcept : handle_(std::move(handle)) {}

    Result<std::size_t> read(std::span<std::byte> out) override {
        if (out.empty()) {
            return std::size_t{0};
        }
        const auto chunk = static_cast<DWORD>(std::min<std::size_t>(
            out.size(), static_cast<std::size_t>(std::numeric_limits<DWORD>::max())));
        DWORD got = 0u;
        if (ReadFile(handle_.h, out.data(), chunk, &got, nullptr) == 0) {
            const DWORD err = GetLastError();
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed reading extracted target file (Win32 error " + std::to_string(err) + ")"));
        }
        return static_cast<std::size_t>(got);
    }

    VoidResult seek(std::uint64_t offset) override {
        if (offset > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max())) {
            return std::unexpected(make_error(ErrorCode::InvalidArgument, "seek offset out of range"));
        }
        LARGE_INTEGER dist{};
        dist.QuadPart = static_cast<LONGLONG>(offset);
        if (SetFilePointerEx(handle_.h, dist, nullptr, FILE_BEGIN) == 0) {
            const DWORD err = GetLastError();
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed seeking extracted target file (Win32 error " + std::to_string(err) + ")"));
        }
        return {};
    }

    Result<std::uint64_t> tell() const override {
        LARGE_INTEGER zero{};
        LARGE_INTEGER pos{};
        if (SetFilePointerEx(handle_.h, zero, &pos, FILE_CURRENT) == 0) {
            const DWORD err = GetLastError();
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed querying position in extracted target file (Win32 error " +
                    std::to_string(err) + ")"));
        }
        if (pos.QuadPart < 0) {
            return std::unexpected(make_error(ErrorCode::IoError, "negative file offset"));
        }
        return static_cast<std::uint64_t>(pos.QuadPart);
    }

    Result<std::uint64_t> size() const override {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(handle_.h, &sz) == 0) {
            const DWORD err = GetLastError();
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed querying size of extracted target file (Win32 error " +
                    std::to_string(err) + ")"));
        }
        if (sz.QuadPart < 0) {
            return std::unexpected(make_error(ErrorCode::IoError, "negative file size"));
        }
        return static_cast<std::uint64_t>(sz.QuadPart);
    }

private:
    UniqueHandle handle_;
};

Result<std::unique_ptr<SeekableStream>> open_extracted_target_win32(
    HANDLE root_dir_handle,
    const std::wstring& canon_dest_final,
    const std::filesystem::path& rel_target) {
    const std::filesystem::path rel_parent = normalize_rel_path(rel_target.parent_path());
    const std::filesystem::path leaf_path = rel_target.filename();
    const std::wstring_view leaf = leaf_path.native();
    if (!is_single_win_component(leaf)) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "invalid target filename"));
    }

    auto opened_parent_opt = open_win_dir_relative(
        root_dir_handle,
        canon_dest_final,
        rel_parent,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        /*create_missing=*/false,
        /*stop_on_missing=*/true,
        nullptr);
    if (!opened_parent_opt) {
        return std::unexpected(opened_parent_opt.error());
    }
    if (!opened_parent_opt->has_value()) {
        return std::unique_ptr<SeekableStream>{nullptr};
    }

    const NtCreateFileFn nt_create_file = resolve_nt_create_file();
    if (nt_create_file == nullptr) {
        return std::unexpected(make_error(
            ErrorCode::IoError, "failed to resolve ntdll!NtCreateFile for safe target reopen"));
    }

    const auto byte_len = static_cast<USHORT>(leaf.size() * sizeof(wchar_t));
    NtUnicodeString us{};
    us.Length = byte_len;
    us.MaximumLength = byte_len;
    us.Buffer = const_cast<PWSTR>(leaf.data());

    NtObjectAttributes oa{};
    oa.Length = static_cast<ULONG>(sizeof(oa));
    oa.RootDirectory = (*opened_parent_opt)->first.h;
    oa.ObjectName = &us;
    oa.Attributes = kObjCaseInsensitive;

    NtIoStatusBlock iosb{};
    HANDLE raw = INVALID_HANDLE_VALUE;
    // Open strictly relative to the pinned parent handle (no FILE_SHARE_DELETE)
    // and disallow writes/deletes while Phase 2 reads the committed target.
    const LONG status = nt_create_file(
        &raw,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &oa,
        &iosb,
        nullptr,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        kFileOpen,
        kFileNonDirectoryFile | kFileOpenReparsePoint | kFileOpenForBackupIntent |
            kFileSynchronousIoNonalert,
        nullptr,
        0u);
    if (status < 0) {
        if (status == kStatusObjectNameNotFound || status == kStatusObjectPathNotFound) {
            return std::unique_ptr<SeekableStream>{nullptr};
        }
        if (status == kStatusFileIsADirectory || status == kStatusNotADirectory) {
            return std::unexpected(make_error(
                ErrorCode::InvalidPath, "extracted target is not a regular file"));
        }
        if (status == kStatusObjectNameInvalid) {
            return std::unexpected(make_error(ErrorCode::InvalidPath, "invalid target filename"));
        }
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to reopen extracted target file (NTSTATUS " + format_nt_status(status) + ")"));
    }
    if (raw == nullptr || raw == INVALID_HANDLE_VALUE) {
        return std::unexpected(make_error(ErrorCode::IoError, "NtCreateFile returned invalid handle"));
    }

    UniqueHandle h(raw);
    FILE_ATTRIBUTE_TAG_INFO tag_info{};
    if (GetFileInformationByHandleEx(h.h, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) == 0) {
        const DWORD err = GetLastError();
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to inspect extracted target attributes (Win32 error " + std::to_string(err) + ")"));
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "refusing to read Windows reparse point / junction target"));
    }
    if ((tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "extracted target is a directory, not a regular file"));
    }
    auto final_path = get_final_path_win32(h.h);
    if (!final_path) {
        return std::unexpected(final_path.error());
    }
    if (!win_path_starts_with_dir(*final_path, (*opened_parent_opt)->second)) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "extracted target escapes destination parent directory"));
    }
    return std::unique_ptr<SeekableStream>(std::make_unique<HandleReadStream>(std::move(h)));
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

#if defined(__linux__)
bool linux_fd_is_casefolded(int fd) noexcept {
#ifdef FS_CASEFOLD_FL
    constexpr unsigned int kFsCasefoldFlag = static_cast<unsigned int>(FS_CASEFOLD_FL);
#else
    constexpr unsigned int kFsCasefoldFlag = 0x40000000u;
#endif
    int flags = 0;
    // Ignore ioctl errors here: filesystems such as tmpfs, overlayfs, or nfs commonly
    // return ENOTTY/EOPNOTSUPP even though they are case-sensitive. Known case-insensitive
    // filesystem types are checked separately via fstatfs().
    if (::ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0) {
        return (static_cast<unsigned int>(flags) & kFsCasefoldFlag) != 0u;
    }
    return false;
}

bool linux_dir_may_be_case_insensitive(int dir_fd) noexcept {
    // Policy: fall back to single-threaded extraction when FS_CASEFOLD_FL is set
    // (ext4/f2fs casefolding), when fstatfs() fails, or when the filesystem magic
    // matches a known case-insensitive or userspace/cross-OS mount whose case
    // semantics cannot be guaranteed case-sensitive (FAT/VFAT/MSDOS, exFAT,
    // NTFS/NTFS3, FUSE, SMB/CIFS/SMB2, HFS/HFS+, NCP, 9p/WSL DrvFs).
    // Standard case-sensitive Linux filesystems (ext4 without FS_CASEFOLD_FL,
    // f2fs without FS_CASEFOLD_FL, tmpfs, btrfs, xfs default, overlayfs) stay
    // parallel-eligible. Note: XFS ASCII-ci (mkfs.xfs -n version=ci) exposes no
    // distinct magic or FS_IOC_GETFLAGS bit and cannot be detected here.
    if (linux_fd_is_casefolded(dir_fd)) {
        return true;
    }
    struct statfs sfs{};
    if (::fstatfs(dir_fd, &sfs) != 0) {
        return true;
    }
    const auto fs_magic = static_cast<std::uint32_t>(sfs.f_type);
    switch (fs_magic) {
        case 0x00004244u: // HFS_SUPER_MAGIC
        case 0x0000482Bu: // HFSPLUS_SUPER_MAGIC
        case 0x00004D44u: // MSDOS_SUPER_MAGIC (FAT12/16/32/VFAT)
        case 0x0000517Bu: // SMB_SUPER_MAGIC
        case 0x0000564Cu: // NCP_SUPER_MAGIC
        case 0x01021997u: // V9FS_MAGIC (9p, including WSL DrvFs mounts of NTFS)
        case 0x2011BAB0u: // EXFAT_SUPER_MAGIC
        case 0x5346544Eu: // NTFS_SB_MAGIC
        case 0x65735546u: // FUSE_SUPER_MAGIC (e.g. ntfs-3g, exfat-fuse)
        case 0x7366746Eu: // NTFS3_SUPER_MAGIC
        case 0xFE534D42u: // SMB2_SUPER_MAGIC
        case 0xFF534D42u: // CIFS_SUPER_MAGIC
            return true;
        default:
            return false;
    }
}
#endif

VoidResult verify_existing_rel_posix(
    int root_fd,
    const std::filesystem::path& rel_path,
    bool is_directory,
    std::unordered_set<std::string>& verified_dirs,
    bool* saw_casefolded = nullptr) {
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
#if defined(__linux__)
        if (saw_casefolded != nullptr && linux_fd_is_casefolded(next_fd)) {
            *saw_casefolded = true;
        }
#else
        (void)saw_casefolded;
#endif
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

class HandleReadStream final : public SeekableStream {
public:
    explicit HandleReadStream(UniqueFd fd) noexcept : fd_(std::move(fd)) {}

    Result<std::size_t> read(std::span<std::byte> out) override {
        if (out.empty()) {
            return std::size_t{0};
        }
        for (;;) {
            const ssize_t n = ::read(fd_.fd, out.data(), out.size());
            if (n < 0) {
                const int err = errno;
                if (err == EINTR) {
                    continue;
                }
                return std::unexpected(make_error(
                    ErrorCode::IoError,
                    "failed reading extracted target file: " +
                        std::error_code(err, std::generic_category()).message()));
            }
            return static_cast<std::size_t>(n);
        }
    }

    VoidResult seek(std::uint64_t offset) override {
        if (offset > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
            return std::unexpected(make_error(ErrorCode::InvalidArgument, "seek offset out of range"));
        }
        if (::lseek(fd_.fd, static_cast<off_t>(offset), SEEK_SET) < 0) {
            const int err = errno;
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed seeking extracted target file: " +
                    std::error_code(err, std::generic_category()).message()));
        }
        return {};
    }

    Result<std::uint64_t> tell() const override {
        const off_t pos = ::lseek(fd_.fd, 0, SEEK_CUR);
        if (pos < 0) {
            const int err = errno;
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed querying position in extracted target file: " +
                    std::error_code(err, std::generic_category()).message()));
        }
        return static_cast<std::uint64_t>(pos);
    }

    Result<std::uint64_t> size() const override {
        struct stat st{};
        if (::fstat(fd_.fd, &st) != 0) {
            const int err = errno;
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed querying size of extracted target file: " +
                    std::error_code(err, std::generic_category()).message()));
        }
        if (st.st_size < 0) {
            return std::unexpected(make_error(ErrorCode::IoError, "negative file size"));
        }
        return static_cast<std::uint64_t>(st.st_size);
    }

private:
    UniqueFd fd_;
};

Result<std::unique_ptr<SeekableStream>> open_extracted_target_posix(
    int root_fd,
    const std::filesystem::path& rel_target) {
    std::vector<std::filesystem::path> parts;
    for (const auto& part : rel_target) {
        if (!part.empty() && part != ".") {
            if (part == "..") {
                return std::unexpected(make_error(ErrorCode::InvalidPath, "refusing to traverse parent component"));
            }
            parts.push_back(part);
        }
    }
    if (parts.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "invalid target filename"));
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

    for (std::size_t idx = 0; idx + 1u < parts.size(); ++idx) {
        const std::string comp = parts[idx].string();
        const int next_fd = ::openat(cur.fd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            const int err = errno;
            if (err == ENOENT) {
                return std::unique_ptr<SeekableStream>{nullptr};
            }
            if (err == ELOOP || err == ENOTDIR) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidPath, "refusing to traverse symlink or non-directory component"));
            }
            return std::unexpected(make_error(
                ErrorCode::IoError,
                "failed to open target parent directory: " +
                    std::error_code(err, std::generic_category()).message()));
        }
        cur.reset(next_fd);
    }

    const std::string leaf = parts.back().string();
    const int file_fd = ::openat(cur.fd, leaf.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (file_fd < 0) {
        const int err = errno;
        if (err == ENOENT) {
            return std::unique_ptr<SeekableStream>{nullptr};
        }
        if (err == ELOOP) {
            return std::unexpected(make_error(
                ErrorCode::InvalidPath, "refusing to read pre-existing symlink target"));
        }
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to reopen extracted target file: " +
                std::error_code(err, std::generic_category()).message()));
    }
    UniqueFd owned_fd(file_fd);
    struct stat st{};
    if (::fstat(owned_fd.fd, &st) != 0) {
        const int err = errno;
        return std::unexpected(make_error(
            ErrorCode::IoError,
            "failed to inspect extracted target file: " +
                std::error_code(err, std::generic_category()).message()));
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        return std::unexpected(make_error(
            ErrorCode::InvalidPath, "extracted target is not a regular file"));
    }
    return std::unique_ptr<SeekableStream>(std::make_unique<HandleReadStream>(std::move(owned_fd)));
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
    // Only reached when parallel collision checking confirmed the destination filesystem
    // is not detected as case-insensitive or casefolded (see linux_dir_may_be_case_insensitive).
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

VoidResult Archive::verify_password(const std::atomic<bool>* cancel_flag) const {
    if (!reader_) {
        return std::unexpected(moved_from_error());
    }
    return reader_->verify_password(cancel_flag);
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
            HANDLE root_dir_handle,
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
            auto opened_parent_opt = open_win_dir_relative(
                root_dir_handle,
                root_final_path,
                rel_parent,
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                /*create_missing=*/ensure_parent_dir,
                /*stop_on_missing=*/false,
                nullptr);
            if (!opened_parent_opt) {
                return std::unexpected(opened_parent_opt.error());
            }
            if (!opened_parent_opt->has_value()) {
                return std::unexpected(make_error(ErrorCode::IoError, "parent directory does not exist"));
            }
            auto opened_parent = std::move(**opened_parent_opt);
            const std::wstring parent_final = std::move(opened_parent.second);
            const std::wstring full_target = join_win_final_path(parent_final, leaf_path);

            if (auto leaf_check = check_win_leaf_not_reparse(
                    opened_parent.first.h, leaf_path.native(), /*require_absent=*/!allow_overwrite);
                !leaf_check) {
                return leaf_check;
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
                parent_handle = std::move(opened_parent.first);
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
            apply_dir_mtime_win32(dest_dir_handle.h, canon_dest_final, dm.rel_path, dm.unix_sec, dm.nsec);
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

#if defined(__linux__)
    const bool linux_case_insensitive_dest = linux_dir_may_be_case_insensitive(dest_dir_fd.fd);
#else
    constexpr bool linux_case_insensitive_dest = false;
#endif

    if (!linux_case_insensitive_dest && detail::resolve_worker_threads(options.threads) > 1u) {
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
            auto sym_check = open_win_dir_relative(
                dest_dir_handle.h,
                canon_dest_final,
                check_dir,
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                /*create_missing=*/false,
                /*stop_on_missing=*/true,
                &verified_existing_dirs);
            if (!sym_check) {
                return std::unexpected(sym_check.error());
            }
            if (!e.is_directory && !rel.empty() && sym_check->has_value()) {
                if (auto leaf_check = check_win_leaf_not_reparse(
                        (*sym_check)->first.h, rel.filename().native(), /*require_absent=*/false);
                    !leaf_check) {
                    return std::unexpected(leaf_check.error());
                }
            }
#else
            bool saw_casefolded = false;
            if (auto sym_check = verify_existing_rel_posix(
                    dest_dir_fd.fd, rel, e.is_directory, verified_existing_dirs, &saw_casefolded);
                !sym_check) {
                return std::unexpected(sym_check.error());
            }
            if (saw_casefolded) {
                has_collision = true;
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
                            dest_dir_handle.h, canon_dest_final, dir_rel, verified_created_dirs, /*create_missing=*/true);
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

            auto committed = std::make_unique<std::atomic<bool>[]>(all_entries.size());
            for (std::size_t i = 0; i < all_entries.size(); ++i) {
                committed[i].store(false, std::memory_order_relaxed);
            }

            auto open_target = [&](std::size_t target_idx, const EntryInfo& target_entry)
                -> Result<std::unique_ptr<SeekableStream>> {
                (void)target_entry;
                if (target_idx >= all_entries.size() ||
                    !committed[target_idx].load(std::memory_order_acquire) ||
                    all_entries[target_idx].is_directory ||
                    all_entries[target_idx].is_link) {
                    return std::unique_ptr<SeekableStream>{nullptr};
                }
#ifdef _WIN32
                return open_extracted_target_win32(
                    dest_dir_handle.h, canon_dest_final, rel_paths[target_idx]);
#else
                return open_extracted_target_posix(dest_dir_fd.fd, rel_paths[target_idx]);
#endif
            };

            auto par_res = reader_->extract_parallel(
                [&](std::size_t idx, const EntryInfo& e) -> Result<std::optional<detail::ParallelSinkLease>> {
                    if (e.is_directory || e.is_link) {
                        return std::optional<detail::ParallelSinkLease>{std::nullopt};
                    }
                    auto disk = std::make_shared<DiskFileSink>();
                    if (auto o = disk->open(
#ifdef _WIN32
                            dest_dir_handle.h,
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
                    lease.commit = [disk, committed_flag = &committed[idx]]() -> VoidResult {
                        auto r = disk->commit();
                        if (r) {
                            committed_flag->store(true, std::memory_order_release);
                        }
                        return r;
                    };
                    lease.abort = [disk]() noexcept { disk->abort(); };
                    return std::optional<detail::ParallelSinkLease>{std::move(lease)};
                },
                options,
                open_target);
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
                        dest_dir_handle.h, canon_dest_final, rel, verified_created_dirs, /*create_missing=*/true);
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
                    dest_dir_handle.h,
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

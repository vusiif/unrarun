/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef UNRARUN_UNRARUN_C_H
#define UNRARUN_UNRARUN_C_H

#include <stddef.h>
#include <stdint.h>

#if defined(UNRARUN_SHARED)
#  if defined(_WIN32) || defined(__CYGWIN__)
#    if defined(UNRARUN_BUILDING)
#      define UNRARUN_API __declspec(dllexport)
#    else
#      define UNRARUN_API __declspec(dllimport)
#    endif
#  elif defined(__GNUC__) && __GNUC__ >= 4
#    define UNRARUN_API __attribute__((visibility("default")))
#  else
#    define UNRARUN_API
#  endif
#else
#  define UNRARUN_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct unrarun_archive unrarun_archive_t;

#ifdef __cplusplus
typedef enum unrarun_status : int {
#else
typedef enum unrarun_status {
#endif
    UNRARUN_OK = 0,
    UNRARUN_ERR_IO = 1,
    UNRARUN_ERR_UNEXPECTED_EOF = 2,
    UNRARUN_ERR_NOT_RAR_ARCHIVE = 3,
    UNRARUN_ERR_UNSUPPORTED_FORMAT = 4,
    UNRARUN_ERR_UNSUPPORTED_FEATURE = 5,
    UNRARUN_ERR_CORRUPT_HEADER = 6,
    UNRARUN_ERR_CORRUPT_DATA = 7,
    UNRARUN_ERR_CHECKSUM_MISMATCH = 8,
    UNRARUN_ERR_PASSWORD_REQUIRED = 9,
    UNRARUN_ERR_WRONG_PASSWORD = 10,
    UNRARUN_ERR_MISSING_VOLUME = 11,
    UNRARUN_ERR_LIMIT_EXCEEDED = 12,
    UNRARUN_ERR_INVALID_PATH = 13,
    UNRARUN_ERR_INVALID_ARGUMENT = 14,
    UNRARUN_ERR_CANCELLED = 15,
    UNRARUN_ERR_INTERNAL = 16
} unrarun_status_t;

#ifdef __cplusplus
typedef enum unrarun_format : int {
#else
typedef enum unrarun_format {
#endif
    UNRARUN_FORMAT_RAR5 = 0,
    UNRARUN_FORMAT_RAR4 = 1
} unrarun_format_t;

typedef struct unrarun_error {
    unrarun_status_t code;
    char message[256];
} unrarun_error_t;

/*
 * ABI versioning & thread-safety notes:
 * - Every public options, vtable, and entry-info struct begins with `uint32_t struct_size`.
 *   Initialize `unrarun_open_options_t` and `unrarun_extract_options_t` via their `*_init()`
 *   helpers, and set `struct_size = (uint32_t)sizeof(s)` on `unrarun_stream_vtable_t`.
 *   For `unrarun_entry_info_t` (output struct), `struct_size == 0` is accepted as
 *   `sizeof(unrarun_entry_info_t)`.
 * - An `unrarun_archive_t` handle is NOT safe for concurrent calls from multiple threads.
 *   Batch APIs (`unrarun_archive_test_all`, `unrarun_archive_extract_all`) parallelize
 *   internally when `threads == 0` (auto) or `threads > 1`.
 * - Custom `unrarun_stream_vtable_t` callbacks are serialized by an internal mutex when
 *   worker threads run concurrently.
 */

typedef struct unrarun_open_options {
    /* Size of this struct in bytes; set by unrarun_open_options_init(). */
    uint32_t struct_size;
    /* Optional null-terminated UTF-8 password (nullable). */
    const char* password;
    uint64_t max_dictionary_bytes;
    uint64_t max_entry_unpacked_bytes;
    uint64_t max_total_unpacked_bytes;
    size_t max_entries;
    size_t max_volumes;
    size_t max_header_bytes;
    size_t max_sfx_scan_bytes;
    uint8_t max_kdf_log;
    uint32_t max_filter_block_bytes;
    size_t max_queued_filters;
    size_t max_ppmd_memory_bytes;
    size_t max_path_bytes;
    size_t max_path_depth;
    int allow_sfx;
    int open_volumes;
} unrarun_open_options_t;

typedef struct unrarun_extract_options {
    /* Size of this struct in bytes; set by unrarun_extract_options_init(). */
    uint32_t struct_size;
    int verify_checksum;
    int overwrite_existing;
    int preserve_mtime;
    /* Worker thread count for batch operations (1 = single-threaded, 0 = auto-detect). */
    uint32_t threads;
} unrarun_extract_options_t;

typedef struct unrarun_stream_vtable {
    /* Size of this struct in bytes; caller must set to (uint32_t)sizeof(*vtable). */
    uint32_t struct_size;
    /* Read up to `capacity` bytes into `buffer`; write actual count to `*out_read` (0 at EOF). */
    unrarun_status_t (*read)(void* user_data, void* buffer, size_t capacity, size_t* out_read);
    /* Seek to absolute byte `offset`. */
    unrarun_status_t (*seek)(void* user_data, uint64_t offset);
    /* Write current absolute byte offset to `*out_offset`. */
    unrarun_status_t (*tell)(void* user_data, uint64_t* out_offset);
    /* Write total stream size in bytes to `*out_size`. */
    unrarun_status_t (*size)(void* user_data, uint64_t* out_size);
    /* Caller-owned context pointer kept valid for the archive lifetime. */
    void* user_data;
} unrarun_stream_vtable_t;

typedef unrarun_status_t (*unrarun_sink_fn)(const void* data, size_t size, void* user_data);

typedef struct unrarun_entry_info {
    /* Size of this struct in bytes (0 is accepted as sizeof(unrarun_entry_info_t)). */
    uint32_t struct_size;
    /* Borrowed UTF-8 archive-internal path (normalized with '/'); valid for archive lifetime. */
    const char* name;
    /* Borrowed raw filename bytes from archive header (nullable when size is 0). */
    const uint8_t* raw_name;
    size_t raw_name_size;

    uint64_t unpacked_size;
    uint64_t packed_size;
    uint64_t attributes;
    uint64_t dictionary_size;

    uint8_t method;
    uint8_t algorithm_version;

    int is_directory;
    int is_link;
    int is_encrypted;
    int is_solid;
    int split_before;
    int split_after;
    int size_unknown;

    int has_mtime;
    int64_t mtime_unix_seconds;
    uint32_t mtime_nanoseconds;

    int has_dos_time;
    uint32_t dos_time;

    int has_crc32;
    uint32_t crc32;

    int has_blake2sp;
    uint8_t blake2sp[32];

    /* Borrowed UTF-8 redirection target (nullable); valid for archive lifetime. */
    const char* redirect_target;
} unrarun_entry_info_t;

UNRARUN_API const char* unrarun_version_string(void);
UNRARUN_API const char* unrarun_status_name(unrarun_status_t status);

UNRARUN_API void unrarun_open_options_init(unrarun_open_options_t* opts);
UNRARUN_API void unrarun_extract_options_init(unrarun_extract_options_t* opts);

UNRARUN_API unrarun_status_t unrarun_archive_open_file(
    const char* utf8_path,
    const unrarun_open_options_t* opts,
    unrarun_archive_t** out_archive,
    unrarun_error_t* err_out);

UNRARUN_API unrarun_status_t unrarun_archive_open_stream(
    const unrarun_stream_vtable_t* vtable,
    const unrarun_open_options_t* opts,
    unrarun_archive_t** out_archive,
    unrarun_error_t* err_out);

UNRARUN_API void unrarun_archive_close(unrarun_archive_t* archive);

UNRARUN_API unrarun_format_t unrarun_archive_format(const unrarun_archive_t* archive);
UNRARUN_API size_t unrarun_archive_entry_count(const unrarun_archive_t* archive);
UNRARUN_API int unrarun_archive_is_solid(const unrarun_archive_t* archive);
UNRARUN_API int unrarun_archive_is_multi_volume(const unrarun_archive_t* archive);
UNRARUN_API int unrarun_archive_has_encrypted_headers(const unrarun_archive_t* archive);
UNRARUN_API int unrarun_archive_needs_password(const unrarun_archive_t* archive);
UNRARUN_API size_t unrarun_archive_volume_count(const unrarun_archive_t* archive);

UNRARUN_API unrarun_status_t unrarun_archive_entry_info(
    const unrarun_archive_t* archive,
    size_t index,
    unrarun_entry_info_t* out_info,
    unrarun_error_t* err_out);

UNRARUN_API unrarun_status_t unrarun_archive_verify_password(
    const unrarun_archive_t* archive,
    unrarun_error_t* err_out);

UNRARUN_API unrarun_status_t unrarun_archive_read_entry(
    unrarun_archive_t* archive,
    size_t index,
    const unrarun_extract_options_t* opts,
    uint8_t** out_data,
    size_t* out_size,
    unrarun_error_t* err_out);

UNRARUN_API void unrarun_free_buffer(void* ptr);

UNRARUN_API unrarun_status_t unrarun_archive_extract_entry(
    unrarun_archive_t* archive,
    size_t index,
    unrarun_sink_fn sink,
    void* user_data,
    const unrarun_extract_options_t* opts,
    unrarun_error_t* err_out);

UNRARUN_API unrarun_status_t unrarun_archive_test_all(
    unrarun_archive_t* archive,
    const unrarun_extract_options_t* opts,
    unrarun_error_t* err_out);

UNRARUN_API unrarun_status_t unrarun_archive_extract_all(
    unrarun_archive_t* archive,
    const char* utf8_dest_dir,
    const unrarun_extract_options_t* opts,
    unrarun_error_t* err_out);

#ifdef __cplusplus
}
#endif

#endif /* UNRARUN_UNRARUN_C_H */

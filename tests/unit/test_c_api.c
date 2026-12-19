/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <unrarun/unrarun_c.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct mem_stream_ctx {
    const uint8_t* data;
    size_t size;
    size_t pos;
} mem_stream_ctx_t;

static unrarun_status_t mem_read(void* user_data, void* buffer, size_t capacity, size_t* out_read) {
    mem_stream_ctx_t* ctx = (mem_stream_ctx_t*)user_data;
    size_t avail = 0;
    size_t n = 0;
    if (ctx == NULL || out_read == NULL) {
        return UNRARUN_ERR_INVALID_ARGUMENT;
    }
    avail = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0u;
    n = (capacity < avail) ? capacity : avail;
    if (n > 0u && buffer != NULL) {
        memcpy(buffer, ctx->data + ctx->pos, n);
        ctx->pos += n;
    }
    *out_read = n;
    return UNRARUN_OK;
}

static unrarun_status_t mem_seek(void* user_data, uint64_t offset) {
    mem_stream_ctx_t* ctx = (mem_stream_ctx_t*)user_data;
    if (ctx == NULL) {
        return UNRARUN_ERR_INVALID_ARGUMENT;
    }
    if (offset > (uint64_t)ctx->size) {
        return UNRARUN_ERR_UNEXPECTED_EOF;
    }
    ctx->pos = (size_t)offset;
    return UNRARUN_OK;
}

static unrarun_status_t mem_tell(void* user_data, uint64_t* out_offset) {
    const mem_stream_ctx_t* ctx = (const mem_stream_ctx_t*)user_data;
    if (ctx == NULL || out_offset == NULL) {
        return UNRARUN_ERR_INVALID_ARGUMENT;
    }
    *out_offset = (uint64_t)ctx->pos;
    return UNRARUN_OK;
}

static unrarun_status_t mem_size(void* user_data, uint64_t* out_size) {
    const mem_stream_ctx_t* ctx = (const mem_stream_ctx_t*)user_data;
    if (ctx == NULL || out_size == NULL) {
        return UNRARUN_ERR_INVALID_ARGUMENT;
    }
    *out_size = (uint64_t)ctx->size;
    return UNRARUN_OK;
}

static int check_cond(int cond, const char* expr, int line) {
    if (!cond) {
        fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        return 1;
    }
    return 0;
}

#define CHECK(expr) do { if (check_cond((expr) ? 1 : 0, #expr, __LINE__)) { return 1; } } while (0)

typedef struct sink_buf {
    uint8_t* data;
    size_t size;
} sink_buf_t;

static unrarun_status_t append_sink(const void* data, size_t size, void* user_data) {
    sink_buf_t* buf = (sink_buf_t*)user_data;
    uint8_t* next = NULL;
    if (size == 0u) {
        return UNRARUN_OK;
    }
    next = (uint8_t*)realloc(buf->data, buf->size + size);
    if (next == NULL) {
        return UNRARUN_ERR_INTERNAL;
    }
    memcpy(next + buf->size, data, size);
    buf->data = next;
    buf->size += size;
    return UNRARUN_OK;
}

/* Truncated RAR5 bytes used to verify error propagation through a C stream vtable. */
static const uint8_t kTruncatedRar5Bytes[] = {
    /* Signature (8 bytes) */
    'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00,
    /* Incomplete main header */
    0xB6, 0x45, 0x0C, 0x91, 0x03, 0x01, 0x00, 0x00,
    0x00
};

int main(void) {
    const char* ver = unrarun_version_string();
    unrarun_open_options_t open_opts;
    unrarun_extract_options_t ext_opts;
    unrarun_error_t err;
    unrarun_archive_t* arch = NULL;
    unrarun_stream_vtable_t vt;
    unrarun_entry_info_t info;
    uint8_t* buf = NULL;
    size_t buf_size = 0u;
    mem_stream_ctx_t ctx;
    const uint8_t not_rar[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

    /* Version and status strings */
    CHECK(ver != NULL && ver[0] != '\0');
    CHECK(strcmp(unrarun_status_name(UNRARUN_OK), "Ok") == 0);
    CHECK(strcmp(unrarun_status_name(UNRARUN_ERR_INVALID_ARGUMENT), "InvalidArgument") == 0);
    CHECK(strcmp(unrarun_status_name(UNRARUN_ERR_INTERNAL), "InternalError") == 0);
    CHECK(strcmp(unrarun_status_name((unrarun_status_t)999), "Unknown") == 0);

    /* Option initialization */
    unrarun_open_options_init(&open_opts);
    CHECK(open_opts.password == NULL);
    CHECK(open_opts.max_dictionary_bytes > 0u);
    CHECK(open_opts.max_ppmd_memory_bytes > 0u);
    CHECK(open_opts.allow_sfx == 1);
    CHECK(open_opts.open_volumes == 1);

    unrarun_extract_options_init(&ext_opts);
    CHECK(ext_opts.verify_checksum == 1);
    CHECK(ext_opts.overwrite_existing == 0);
    CHECK(ext_opts.preserve_mtime == 1);

    /* Null argument validation */
    unrarun_open_options_init(NULL);
    unrarun_extract_options_init(NULL);
    unrarun_archive_close(NULL);
    unrarun_free_buffer(NULL);

    CHECK(unrarun_archive_entry_count(NULL) == 0u);
    CHECK(unrarun_archive_volume_count(NULL) == 0u);
    CHECK(unrarun_archive_is_solid(NULL) == 0);
    CHECK(unrarun_archive_is_multi_volume(NULL) == 0);
    CHECK(unrarun_archive_has_encrypted_headers(NULL) == 0);
    CHECK(unrarun_archive_needs_password(NULL) == 0);
    CHECK(unrarun_archive_format(NULL) == UNRARUN_FORMAT_RAR5);

    memset(&err, 0, sizeof(err));
    CHECK(unrarun_archive_open_file(NULL, &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(err.code == UNRARUN_ERR_INVALID_ARGUMENT && err.message[0] != '\0');
    CHECK(unrarun_archive_open_file("", &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_open_file("missing.rar", &open_opts, NULL, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_open_stream(NULL, &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_entry_info(NULL, 0u, &info, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_verify_password(NULL, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_read_entry(NULL, 0u, &ext_opts, &buf, &buf_size, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_extract_entry(NULL, 0u, append_sink, NULL, &ext_opts, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_test_all(NULL, &ext_opts, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_extract_all(NULL, ".", &ext_opts, &err) == UNRARUN_ERR_INVALID_ARGUMENT);

    /* Incomplete stream vtable rejected */
    memset(&vt, 0, sizeof(vt));
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);

    /* Invalid archive bytes via custom C stream vtable */
    vt.read = mem_read;
    vt.seek = mem_seek;
    vt.tell = mem_tell;
    vt.size = mem_size;
    ctx.data = not_rar;
    ctx.size = sizeof(not_rar);
    ctx.pos = 0u;
    vt.user_data = &ctx;
    open_opts.allow_sfx = 0;
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) == UNRARUN_ERR_NOT_RAR_ARCHIVE);
    CHECK(arch == NULL && err.code == UNRARUN_ERR_NOT_RAR_ARCHIVE);

    /* Truncated/corrupt RAR5 bytes via C stream vtable */
    ctx.data = kTruncatedRar5Bytes;
    ctx.size = sizeof(kTruncatedRar5Bytes);
    ctx.pos = 0u;
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) != UNRARUN_OK);
    CHECK(arch == NULL);

#ifdef UNRARUN_TEST_ARCHIVE_PATH
    /* Optional real fixture round-trip (open, list, read, sink extract, test_all). */
    unrarun_open_options_init(&open_opts);
    CHECK(unrarun_archive_open_file(UNRARUN_TEST_ARCHIVE_PATH, &open_opts, &arch, &err) == UNRARUN_OK);
    CHECK(arch != NULL);
    CHECK(unrarun_archive_test_all(arch, &ext_opts, &err) == UNRARUN_OK);
    {
        size_t count = unrarun_archive_entry_count(arch);
        size_t i = 0u;
        for (i = 0u; i < count; ++i) {
            CHECK(unrarun_archive_entry_info(arch, i, &info, &err) == UNRARUN_OK);
            CHECK(info.name != NULL);
            if (!info.is_directory && !info.is_link && !info.is_encrypted) {
                sink_buf_t sbuf = {NULL, 0u};
                CHECK(unrarun_archive_read_entry(arch, i, &ext_opts, &buf, &buf_size, &err) == UNRARUN_OK);
                CHECK(unrarun_archive_extract_entry(arch, i, append_sink, &sbuf, &ext_opts, &err) == UNRARUN_OK);
                CHECK(sbuf.size == buf_size);
                if (buf_size > 0u) {
                    CHECK(memcmp(sbuf.data, buf, buf_size) == 0);
                }
                free(sbuf.data);
                unrarun_free_buffer(buf);
                buf = NULL;
                buf_size = 0u;
                break;
            }
        }
    }
    unrarun_archive_close(arch);
#endif

    puts("C API tests passed");
    return 0;
}

/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <unrarun/unrarun_c.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <process.h>
#include <wchar.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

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

/* Minimal IEEE CRC-32 and RAR5 builder for self-contained C11 ABI tests. */
static uint32_t c_crc32_update(uint32_t crc, const uint8_t* data, size_t len) {
    uint32_t c = ~crc;
    size_t i = 0u;
    for (i = 0u; i < len; ++i) {
        int b = 0;
        c ^= (uint32_t)data[i];
        for (b = 0; b < 8; ++b) {
            c = (c & 1u) ? ((c >> 1u) ^ 0xEDB88320u) : (c >> 1u);
        }
    }
    return ~c;
}

typedef struct byte_vec {
    uint8_t* data;
    size_t size;
    size_t cap;
} byte_vec_t;

static int bvec_push(byte_vec_t* v, const void* src, size_t n) {
    size_t need = v->size + n;
    if (n == 0u) {
        return 0;
    }
    if (need > v->cap) {
        size_t next_cap = (v->cap == 0u) ? 256u : v->cap;
        uint8_t* next = NULL;
        while (next_cap < need) {
            next_cap *= 2u;
        }
        next = (uint8_t*)realloc(v->data, next_cap);
        if (next == NULL) {
            return 1;
        }
        v->data = next;
        v->cap = next_cap;
    }
    memcpy(v->data + v->size, src, n);
    v->size = need;
    return 0;
}

static int bvec_push_vint(byte_vec_t* v, uint64_t val) {
    do {
        uint8_t b = (uint8_t)(val & 0x7Fu);
        val >>= 7u;
        if (val != 0u) {
            b |= 0x80u;
        }
        if (bvec_push(v, &b, 1u) != 0) {
            return 1;
        }
    } while (val != 0u);
    return 0;
}

static int bvec_push_le32(byte_vec_t* v, uint32_t val) {
    uint8_t le[4];
    le[0] = (uint8_t)(val & 0xFFu);
    le[1] = (uint8_t)((val >> 8u) & 0xFFu);
    le[2] = (uint8_t)((val >> 16u) & 0xFFu);
    le[3] = (uint8_t)((val >> 24u) & 0xFFu);
    return bvec_push(v, le, 4u);
}

static int rar5_append_block(byte_vec_t* arch, const byte_vec_t* body) {
    byte_vec_t sz = {NULL, 0u, 0u};
    uint32_t crc = 0u;
    int rc = 1;
    if (bvec_push_vint(&sz, (uint64_t)body->size) != 0) {
        goto done;
    }
    crc = c_crc32_update(crc, sz.data, sz.size);
    crc = c_crc32_update(crc, body->data, body->size);
    if (bvec_push_le32(arch, crc) != 0 ||
        bvec_push(arch, sz.data, sz.size) != 0 ||
        bvec_push(arch, body->data, body->size) != 0) {
        goto done;
    }
    rc = 0;
done:
    free(sz.data);
    return rc;
}

static int rar5_append_stored_file(
    byte_vec_t* arch,
    const char* utf8_name,
    const uint8_t* payload,
    size_t payload_len) {
    byte_vec_t body = {NULL, 0u, 0u};
    size_t name_len = strlen(utf8_name);
    uint32_t crc = (payload_len > 0u) ? c_crc32_update(0u, payload, payload_len) : 0u;
    int rc = 1;
    if (bvec_push_vint(&body, 2u) != 0 ||
        bvec_push_vint(&body, 0x02u) != 0 ||
        bvec_push_vint(&body, (uint64_t)payload_len) != 0 ||
        bvec_push_vint(&body, 0x04u) != 0 ||
        bvec_push_vint(&body, (uint64_t)payload_len) != 0 ||
        bvec_push_vint(&body, 0u) != 0 ||
        bvec_push_le32(&body, crc) != 0 ||
        bvec_push_vint(&body, 0u) != 0 ||
        bvec_push_vint(&body, 0u) != 0 ||
        bvec_push_vint(&body, (uint64_t)name_len) != 0 ||
        bvec_push(&body, utf8_name, name_len) != 0 ||
        rar5_append_block(arch, &body) != 0 ||
        bvec_push(arch, payload, payload_len) != 0) {
        goto done;
    }
    rc = 0;
done:
    free(body.data);
    return rc;
}

static int build_synthetic_rar5(byte_vec_t* out) {
    static const uint8_t kSig[8] = {'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00};
    static const uint8_t kHello[] = "hello from C11!";
    static const uint8_t kUtf8Payload[] = "utf8-ok";
    /* "utf8/中文_é.txt" encoded in UTF-8 via hex escapes. */
    static const char kUtf8Name[] = "utf8/\xE4\xB8\xAD\xE6\x96\x87_\xC3\xA9.txt";
    byte_vec_t main_body = {NULL, 0u, 0u};
    byte_vec_t end_body = {NULL, 0u, 0u};
    int rc = 1;

    out->data = NULL;
    out->size = 0u;
    out->cap = 0u;

    if (bvec_push(out, kSig, sizeof(kSig)) != 0) {
        goto done;
    }
    if (bvec_push_vint(&main_body, 1u) != 0 ||
        bvec_push_vint(&main_body, 0u) != 0 ||
        bvec_push_vint(&main_body, 0u) != 0 ||
        rar5_append_block(out, &main_body) != 0) {
        goto done;
    }
    if (rar5_append_stored_file(out, "empty.bin", NULL, 0u) != 0 ||
        rar5_append_stored_file(out, "dir/hello.txt", kHello, sizeof(kHello) - 1u) != 0 ||
        rar5_append_stored_file(out, kUtf8Name, kUtf8Payload, sizeof(kUtf8Payload) - 1u) != 0) {
        goto done;
    }
    if (bvec_push_vint(&end_body, 5u) != 0 ||
        bvec_push_vint(&end_body, 0u) != 0 ||
        bvec_push_vint(&end_body, 0u) != 0 ||
        rar5_append_block(out, &end_body) != 0) {
        goto done;
    }
    rc = 0;
done:
    free(main_body.data);
    free(end_body.data);
    return rc;
}

static int make_temp_dir_utf8(char* out_path, size_t out_cap, const char* tag) {
    static unsigned long counter = 0ul;
    unsigned long id = ++counter;
#ifdef _WIN32
    wchar_t wbase[MAX_PATH];
    wchar_t wtag[64];
    wchar_t wfull[MAX_PATH];
    DWORD len = GetTempPathW((DWORD)(sizeof(wbase) / sizeof(wbase[0])), wbase);
    int n = 0;
    if (len == 0u || len >= (DWORD)(sizeof(wbase) / sizeof(wbase[0]))) {
        return 1;
    }
    while (len > 0u && (wbase[len - 1u] == L'\\' || wbase[len - 1u] == L'/')) {
        wbase[--len] = L'\0';
    }
    if (MultiByteToWideChar(CP_UTF8, 0, tag, -1, wtag, (int)(sizeof(wtag) / sizeof(wtag[0]))) <= 0) {
        return 1;
    }
    if (swprintf(wfull, sizeof(wfull) / sizeof(wfull[0]), L"%ls\\unrarun_c_%ls_%d_%lu", wbase, wtag, _getpid(), id) <= 0) {
        return 1;
    }
    if (CreateDirectoryW(wfull, NULL) == 0) {
        return 1;
    }
    n = WideCharToMultiByte(CP_UTF8, 0, wfull, -1, out_path, (int)out_cap, NULL, NULL);
    return (n > 0) ? 0 : 1;
#else
    const char* base = getenv("TMPDIR");
    if (base == NULL || base[0] == '\0') {
        base = "/tmp";
    }
    if (snprintf(out_path, out_cap, "%s/unrarun_c_%s_%ld_%lu", base, tag, (long)getpid(), id) <= 0) {
        return 1;
    }
    if (mkdir(out_path, 0700) != 0) {
        return 1;
    }
    return 0;
#endif
}

static void remove_file_utf8(const char* utf8_path) {
#ifdef _WIN32
    wchar_t wpath[MAX_PATH];
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, wpath, MAX_PATH);
    if (n > 0) {
        (void)DeleteFileW(wpath);
    }
#else
    (void)remove(utf8_path);
#endif
}

static void remove_dir_utf8(const char* utf8_path) {
#ifdef _WIN32
    wchar_t wpath[MAX_PATH];
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, wpath, MAX_PATH);
    if (n > 0) {
        (void)RemoveDirectoryW(wpath);
    }
#else
    (void)rmdir(utf8_path);
#endif
}

static int file_matches_bytes_utf8(const char* utf8_path, const uint8_t* expected, size_t expected_len) {
    FILE* fp = NULL;
    uint8_t buf[64];
    size_t got = 0u;
#ifdef _WIN32
    wchar_t wpath[MAX_PATH];
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, wpath, MAX_PATH);
    if (n <= 0) {
        return 0;
    }
    fp = _wfopen(wpath, L"rb");
#else
    fp = fopen(utf8_path, "rb");
#endif
    if (fp == NULL) {
        return 0;
    }
    if (expected_len > sizeof(buf)) {
        fclose(fp);
        return 0;
    }
    got = fread(buf, 1u, sizeof(buf), fp);
    fclose(fp);
    if (got != expected_len) {
        return 0;
    }
    if (expected_len > 0u && memcmp(buf, expected, expected_len) != 0) {
        return 0;
    }
    return 1;
}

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
    CHECK(open_opts.struct_size == (uint32_t)sizeof(open_opts));
    CHECK(open_opts.password == NULL);
    CHECK(open_opts.max_dictionary_bytes > 0u);
    CHECK(open_opts.max_ppmd_memory_bytes > 0u);
    CHECK(open_opts.allow_sfx == 1);
    CHECK(open_opts.open_volumes == 1);

    unrarun_extract_options_init(&ext_opts);
    CHECK(ext_opts.struct_size == (uint32_t)sizeof(ext_opts));
    CHECK(ext_opts.verify_checksum == 1);
    CHECK(ext_opts.overwrite_existing == 0);
    CHECK(ext_opts.preserve_mtime == 1);
    CHECK(ext_opts.threads == 1u);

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

    /* Incomplete stream vtable and invalid struct_size rejected */
    memset(&vt, 0, sizeof(vt));
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    vt.struct_size = 4u;
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);

    /* Invalid archive bytes via custom C stream vtable */
    vt.struct_size = (uint32_t)sizeof(vt);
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

    /* Truncated/invalid open_options struct_size rejected */
    open_opts.struct_size = 0u;
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    CHECK(unrarun_archive_open_file("missing.rar", &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    open_opts.struct_size = 4u;
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
    unrarun_open_options_init(&open_opts);
    open_opts.allow_sfx = 0;

    /* Truncated/corrupt RAR5 bytes via C stream vtable */
    ctx.data = kTruncatedRar5Bytes;
    ctx.size = sizeof(kTruncatedRar5Bytes);
    ctx.pos = 0u;
    CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) != UNRARUN_OK);
    CHECK(arch == NULL);

    /* Self-contained synthetic RAR5 archive tests (custom stream + threads=4,
     * extract_all, 0-byte read, UTF-8 path, out-of-range entry_info, struct_size ABI). */
    {
        byte_vec_t syn = {NULL, 0u, 0u};
        char tmp_seq[512];
        char tmp_par[512];
        char path_buf[640];
        static const char kUtf8Name[] = "utf8/\xE4\xB8\xAD\xE6\x96\x87_\xC3\xA9.txt";
        static const uint8_t kHello[] = "hello from C11!";
        static const uint8_t kUtf8Payload[] = "utf8-ok";
        struct {
            uint32_t struct_size;
            int verify_checksum;
            int overwrite_existing;
            int preserve_mtime;
        } legacy_ext_opts;

        CHECK(build_synthetic_rar5(&syn) == 0);
        ctx.data = syn.data;
        ctx.size = syn.size;
        ctx.pos = 0u;
        unrarun_open_options_init(&open_opts);
        CHECK(unrarun_archive_open_stream(&vt, &open_opts, &arch, &err) == UNRARUN_OK);
        CHECK(arch != NULL);
        CHECK(unrarun_archive_entry_count(arch) == 3u);

        /* Out-of-range entry_info rejected */
        memset(&info, 0, sizeof(info));
        CHECK(unrarun_archive_entry_info(arch, 3u, &info, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
        CHECK(unrarun_archive_entry_info(arch, (size_t)-1, &info, &err) == UNRARUN_ERR_INVALID_ARGUMENT);

        /* Truncated entry_info struct_size rejected */
        info.struct_size = 4u;
        CHECK(unrarun_archive_entry_info(arch, 0u, &info, &err) == UNRARUN_ERR_INVALID_ARGUMENT);

        /* Zero-init entry_info accepted and populated with struct_size */
        memset(&info, 0, sizeof(info));
        CHECK(unrarun_archive_entry_info(arch, 0u, &info, &err) == UNRARUN_OK);
        CHECK(info.struct_size == (uint32_t)sizeof(info));
        CHECK(strcmp(info.name, "empty.bin") == 0);
        CHECK(info.unpacked_size == 0u);

        /* 0-byte read_entry returns OK with NULL buffer and size 0 */
        {
            uint8_t dummy_byte = 0u;
            buf = &dummy_byte;
            buf_size = 99u;
            CHECK(unrarun_archive_read_entry(arch, 0u, &ext_opts, &buf, &buf_size, &err) == UNRARUN_OK);
            CHECK(buf == NULL && buf_size == 0u);
        }

        /* Non-ASCII UTF-8 filename preserved */
        memset(&info, 0, sizeof(info));
        CHECK(unrarun_archive_entry_info(arch, 2u, &info, &err) == UNRARUN_OK);
        CHECK(strcmp(info.name, kUtf8Name) == 0);

        /* Truncated extract_options struct_size rejected */
        ext_opts.struct_size = 4u;
        CHECK(unrarun_archive_read_entry(arch, 0u, &ext_opts, &buf, &buf_size, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
        CHECK(unrarun_archive_extract_entry(arch, 0u, append_sink, NULL, &ext_opts, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
        CHECK(unrarun_archive_test_all(arch, &ext_opts, &err) == UNRARUN_ERR_INVALID_ARGUMENT);
        CHECK(unrarun_archive_extract_all(arch, ".", &ext_opts, &err) == UNRARUN_ERR_INVALID_ARGUMENT);

        /* Legacy v0.2.0 extract_options without `threads` field accepted safely */
        legacy_ext_opts.struct_size = (uint32_t)sizeof(legacy_ext_opts);
        legacy_ext_opts.verify_checksum = 1;
        legacy_ext_opts.overwrite_existing = 1;
        legacy_ext_opts.preserve_mtime = 0;
        CHECK(unrarun_archive_test_all(arch, (const unrarun_extract_options_t*)&legacy_ext_opts, &err) == UNRARUN_OK);

        /* Custom stream + threads=4 test_all */
        unrarun_extract_options_init(&ext_opts);
        ext_opts.threads = 4u;
        CHECK(unrarun_archive_test_all(arch, &ext_opts, &err) == UNRARUN_OK);

        /* extract_all with threads=1 and threads=4 over custom stream */
        CHECK(make_temp_dir_utf8(tmp_seq, sizeof(tmp_seq), "seq") == 0);
        ext_opts.threads = 1u;
        ext_opts.overwrite_existing = 1;
        CHECK(unrarun_archive_extract_all(arch, tmp_seq, &ext_opts, &err) == UNRARUN_OK);
        snprintf(path_buf, sizeof(path_buf), "%s/empty.bin", tmp_seq);
        CHECK(file_matches_bytes_utf8(path_buf, NULL, 0u));
        remove_file_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/dir/hello.txt", tmp_seq);
        CHECK(file_matches_bytes_utf8(path_buf, kHello, sizeof(kHello) - 1u));
        remove_file_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/%s", tmp_seq, kUtf8Name);
        CHECK(file_matches_bytes_utf8(path_buf, kUtf8Payload, sizeof(kUtf8Payload) - 1u));
        remove_file_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/dir", tmp_seq);
        remove_dir_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/utf8", tmp_seq);
        remove_dir_utf8(path_buf);
        remove_dir_utf8(tmp_seq);

        CHECK(make_temp_dir_utf8(tmp_par, sizeof(tmp_par), "par") == 0);
        ext_opts.threads = 4u;
        ext_opts.overwrite_existing = 1;
        CHECK(unrarun_archive_extract_all(arch, tmp_par, &ext_opts, &err) == UNRARUN_OK);
        snprintf(path_buf, sizeof(path_buf), "%s/empty.bin", tmp_par);
        CHECK(file_matches_bytes_utf8(path_buf, NULL, 0u));
        remove_file_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/dir/hello.txt", tmp_par);
        CHECK(file_matches_bytes_utf8(path_buf, kHello, sizeof(kHello) - 1u));
        remove_file_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/%s", tmp_par, kUtf8Name);
        CHECK(file_matches_bytes_utf8(path_buf, kUtf8Payload, sizeof(kUtf8Payload) - 1u));
        remove_file_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/dir", tmp_par);
        remove_dir_utf8(path_buf);
        snprintf(path_buf, sizeof(path_buf), "%s/utf8", tmp_par);
        remove_dir_utf8(path_buf);
        remove_dir_utf8(tmp_par);

        unrarun_archive_close(arch);
        arch = NULL;
        free(syn.data);
    }

#ifdef UNRARUN_TEST_ARCHIVE_PATH
    /* Optional real fixture round-trip (open, list, read, sink extract, test_all, verify_password). */
    unrarun_open_options_init(&open_opts);
    unrarun_extract_options_init(&ext_opts);
    CHECK(unrarun_archive_open_file(UNRARUN_TEST_ARCHIVE_PATH, &open_opts, &arch, &err) == UNRARUN_OK);
    CHECK(arch != NULL);
    CHECK(unrarun_archive_test_all(arch, &ext_opts, &err) == UNRARUN_OK);
    ext_opts.threads = 0u;
    CHECK(unrarun_archive_test_all(arch, &ext_opts, &err) == UNRARUN_OK);
    ext_opts.threads = 1u;
    {
        size_t count = unrarun_archive_entry_count(arch);
        size_t i = 0u;
        for (i = 0u; i < count; ++i) {
            memset(&info, 0, sizeof(info));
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
    arch = NULL;

    /* Optional encrypted fixture check for unrarun_archive_verify_password. */
    {
        static const char kFixturePath[] = UNRARUN_TEST_ARCHIVE_PATH;
        char enc_path[512];
        const char* slash = strrchr(kFixturePath, '/');
        const char* bslash = strrchr(kFixturePath, '\\');
        const char* sep = (bslash != NULL && (slash == NULL || bslash > slash)) ? bslash : slash;
        if (sep != NULL) {
            size_t dir_len = (size_t)(sep - kFixturePath) + 1u;
            if (dir_len + 8u < sizeof(enc_path)) {
                FILE* probe = NULL;
                memcpy(enc_path, kFixturePath, dir_len);
                memcpy(enc_path + dir_len, "enc.rar", 8u);
                probe = fopen(enc_path, "rb");
                if (probe != NULL) {
                    fclose(probe);
                    unrarun_open_options_init(&open_opts);
                    open_opts.password = "wrong-pw";
                    CHECK(unrarun_archive_open_file(enc_path, &open_opts, &arch, &err) == UNRARUN_OK);
                    CHECK(unrarun_archive_verify_password(arch, &err) == UNRARUN_ERR_WRONG_PASSWORD);
                    unrarun_archive_close(arch);
                    arch = NULL;

                    unrarun_open_options_init(&open_opts);
                    open_opts.password = "parola \xE2\x9C\x93 123";
                    CHECK(unrarun_archive_open_file(enc_path, &open_opts, &arch, &err) == UNRARUN_OK);
                    CHECK(unrarun_archive_verify_password(arch, &err) == UNRARUN_OK);
                    unrarun_archive_close(arch);
                    arch = NULL;
                }
            }
        }
    }
#else
    puts("[SKIP] UNRARUN_TEST_ARCHIVE_PATH not defined; skipping real fixture C API round-trip");
#endif

    puts("C API tests passed");
    return 0;
}

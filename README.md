# unrarun

Clean-room, **GPL-3.0-or-later** C++23 RAR 1.5–4.x and RAR5 / RAR7 decompression library with full decryption support, thin C11 ABI, and zero external runtime dependencies.

## Features (v2.1)

- **Formats**:
  - **RAR5 (v0) & RAR7 (v1)**: Stored (method 0), LZSS + Huffman (methods 1–5), 80-symbol distance tables, intermediate dictionary sizes, `DELTA` / `E8` / `E8E9` / `ARM` post-decode filters, BLAKE2sp & tweaked CRC32 checksums, solid archives, and SFX prefix scanning.
  - **RAR 1.5–4.x (RAR4 / RAR3 / RAR 2.0 / RAR 1.5)**: CRC16 block parsing, 64-bit sizes, DOS & `0x1000` extended timestamps, `0x200` Unicode filenames, `unpack29` (LZ + bounds-checked flat-arena PPMd var.H), native fast paths for all 6 standard filters (`E8`, `E8E9`, `ITANIUM`, `DELTA`, `RGB`, `AUDIO`; custom RarVM bytecode is intentionally rejected for security), `unpack20` (LZ + multichannel audio), and `unpack15` (adaptive LZ). Legacy RAR 1.3/1.4 (`RE~^`) is explicitly rejected with `UnsupportedFormat`.
- **Encryption & Hardware Acceleration**:
  - Built-in portable C++23 `AES-256-CBC`, `AES-128-CBC`, `SHA-256`, `HMAC-SHA256`, `PBKDF2-HMAC-SHA256`, and `SHA-1` behind an internal `CryptoBackend` seam, with HMAC-tagged LRU KDF caches (`Rar5KdfCache`, `Rar4KdfCache`) and `secure_zero` key wiping.
  - Optional runtime-dispatched x86 **AES-NI** (4-way parallel CBC decryption) and **SHA-NI** (accelerated SHA-256 / SHA-1 & RAR5/RAR4 KDFs), enabled via `UNRARUN_ENABLE_SIMD=ON` (default) with automatic CPUID detection and zero-dependency portable C++23 fallback.
  - Full per-file encryption (`-p`) and encrypted headers (`-hp`) for both RAR5/RAR7 and RAR3/4 (including RAR4's `>= 64`-byte password block-rewrite quirk), plus legacy RAR 1.5 / 2.0 ciphers and `verify_password()`.
- **Parallel Decompression**:
  - Opt-in multi-threaded `Archive::test_all()` and `Archive::extract_all()` (`ExtractOptions::threads`, `unrarun_extract_options_t::threads`, CLI `-j <N>` / `--threads <N>`, `0` = auto) across non-solid entries and independent solid blocks, with lock-free per-worker disk handles, atomic total-byte budget enforcement, cooperative cancellation, and automatic single-threaded fallback on destination path collisions.
- **Multi-volume**: `.partN.rar` and `.rar/.r00/.r01` sets for both RAR4 and RAR5, including opening from a middle volume and split encrypted files.
- **Safety**: `std::expected`-based error handling, configurable `DecodeLimits` (dictionary cap, PPMd arena cap, unpacked size caps, KDF iteration cap, filter block/queue caps), cooperative cancellation, and path-traversal / NTFS junction / Windows reserved-name extraction defenses.
- **C11 ABI**: Thin, exception-trapping `include/unrarun/unrarun_c.h` C11 header over the unified C++23 API.
- **Portability**: Strictly standard C++23 (`CMAKE_CXX_EXTENSIONS OFF`, no GNU/Clang extensions) for clean source integration under Clang, GCC, and MSVC.

## Build & Test

Local presets target MSYS2 UCRT64 Clang + Ninja + CMake:

```bash
cmake --preset debug-clang
cmake --build --preset debug-clang
ctest --preset debug-clang --output-on-failure
```

Additional presets: `release-clang`, `ubsan-trap-clang`.

## Embedding via CMake

```cmake
set(UNRARUN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(UNRARUN_BUILD_CLI OFF CACHE BOOL "" FORCE)
add_subdirectory(unrarun)
target_link_libraries(my_app PRIVATE unrarun::unrarun)
```

## Quick Example (C++23)

```cpp
#include <unrarun/unrarun.hpp>

unrarun::OpenOptions opts;
opts.password = "secret";

auto archive = unrarun::Archive::open("sample.rar", opts);
if (!archive) {
    // inspect archive.error().code / message
}
auto bytes = archive->read_entry(0);
```

## Quick Example (C11)

```c
#include <unrarun/unrarun_c.h>

unrarun_open_options_t opts;
unrarun_open_options_init(&opts);
opts.password = "secret";

unrarun_archive_t* arch = NULL;
unrarun_error_t err = {0};
if (unrarun_archive_open_file("sample.rar", &opts, &arch, &err) == UNRARUN_OK) {
    unrarun_archive_test_all(arch, NULL, &err);
    unrarun_archive_close(arch);
}
```

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE) and [NOTICE](NOTICE).

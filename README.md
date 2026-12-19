# unrarun

Clean-room, **GPL-3.0-or-later** C++23 RAR5 / RAR7 decompression library with full decryption support and zero external runtime dependencies.

## Features (v1)

- **Formats**: RAR5 (v0) and RAR7 (v1, including 80-symbol distance tables and intermediate dictionary sizes), decompression only.
- **Compression**: Stored (method 0) and LZSS + Huffman (methods 1–5), `DELTA` / `E8` / `E8E9` / `ARM` post-decode filters, solid archives, and SFX prefix scanning.
- **Encryption**: Built-in portable C++23 `AES-256-CBC`, `SHA-256`, `HMAC-SHA256`, `PBKDF2-HMAC-SHA256` (behind a minimal internal `CryptoBackend` seam) with KDF key caching, per-file encryption (`-p`), encrypted headers (`-hp`), fast `verify_password()`, and tweaked CRC32 / BLAKE2sp checksums.
- **Multi-volume**: `.partN.rar` and `.rar/.r00/.r01` sets, including opening from a middle volume and split encrypted files.
- **Safety**: `std::expected`-based error handling, configurable `DecodeLimits` (dictionary cap, unpacked size cap, KDF iteration cap, filter block cap), cooperative cancellation, and path-traversal / Windows reserved-name extraction defenses.
- **Portability**: Strictly standard C++23 (`CMAKE_CXX_EXTENSIONS OFF`, no GNU/Clang extensions) for clean source integration under both Clang/GCC and MSVC.

### Planned for v2

- RAR 2.9–4.x (RAR3/4: LZ, PPMd var.H, RarVM filters, SHA-1 KDF, AES-128-CBC)
- Legacy RAR 1.5 / 2.0
- Thin C11 ABI wrapper (`unrarun_c.h`) over the stabilized C++23 API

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

## Quick Example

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

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE) and [NOTICE](NOTICE).

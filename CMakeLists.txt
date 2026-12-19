cmake_minimum_required(VERSION 3.25)

project(unrarun
    VERSION 0.2.0
    DESCRIPTION "Clean-room GPL-3.0-or-later C++23 RAR 1.5-4.x and RAR5/RAR7 decompressor"
    LANGUAGES CXX
)

option(UNRARUN_BUILD_TESTS "Build unrarun unit and integration tests" ${PROJECT_IS_TOP_LEVEL})
option(UNRARUN_BUILD_CLI "Build unrarun verification CLI" ${PROJECT_IS_TOP_LEVEL})
option(UNRARUN_ENABLE_UBSAN_TRAP "Enable runtime-free trapping UBSan (Clang/GCC)" OFF)

set(UNRARUN_HEADERS
    include/unrarun/archive.hpp
    include/unrarun/entry.hpp
    include/unrarun/error.hpp
    include/unrarun/options.hpp
    include/unrarun/stream.hpp
    include/unrarun/version.hpp
    include/unrarun/unrarun.hpp
    include/unrarun/unrarun_c.h
)

set(UNRARUN_SOURCES
    src/archive/archive.cpp
    src/c_api/unrarun_c.cpp
    src/core/error.cpp
    src/core/huffman.cpp
    src/core/safe_path.cpp
    src/core/window.cpp
    src/io/stream.cpp
    src/io/volume_set.cpp
    src/crypto/crc32.cpp
    src/crypto/blake2sp.cpp
    src/crypto/sha1.cpp
    src/crypto/sha256.cpp
    src/crypto/aes128.cpp
    src/crypto/aes256.cpp
    src/crypto/crypto_backend.cpp
    src/crypto/rar4_crypto.cpp
    src/crypto/rar5_crypto.cpp
    src/crypto/rar_legacy_crypto.cpp
    src/format/rar4/headers.cpp
    src/format/rar4/filters.cpp
    src/format/rar4/ppmd.cpp
    src/format/rar4/unpack15.cpp
    src/format/rar4/unpack20.cpp
    src/format/rar4/unpack29.cpp
    src/format/rar4/rar4_reader.cpp
    src/format/rar5/decoder.cpp
    src/format/rar5/filters.cpp
    src/format/rar5/headers.cpp
    src/format/rar5/rar5_reader.cpp
    src/version.cpp
)

add_library(unrarun STATIC ${UNRARUN_HEADERS} ${UNRARUN_SOURCES})
add_library(unrarun::unrarun ALIAS unrarun)

target_compile_features(unrarun PUBLIC cxx_std_23)
set_target_properties(unrarun PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

target_include_directories(unrarun
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(MSVC)
    target_compile_options(unrarun PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(unrarun PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
    )
    target_compile_definitions(unrarun PRIVATE
        $<$<CONFIG:Debug>:_GLIBCXX_ASSERTIONS>
    )
    if(UNRARUN_ENABLE_UBSAN_TRAP)
        target_compile_options(unrarun PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
        target_link_options(unrarun PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
    endif()
endif()

if(UNRARUN_BUILD_CLI)
    add_executable(unrarun-cli src/cli/main.cpp)
    target_link_libraries(unrarun-cli PRIVATE unrarun::unrarun)
    target_include_directories(unrarun-cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(WIN32)
        target_link_libraries(unrarun-cli PRIVATE shell32)
    endif()
    set_target_properties(unrarun-cli PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    if(MSVC)
        target_compile_options(unrarun-cli PRIVATE /W4 /permissive- /utf-8)
    else()
        target_compile_options(unrarun-cli PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
        )
        target_compile_definitions(unrarun-cli PRIVATE
            $<$<CONFIG:Debug>:_GLIBCXX_ASSERTIONS>
        )
        if(UNRARUN_ENABLE_UBSAN_TRAP)
            target_compile_options(unrarun-cli PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
            target_link_options(unrarun-cli PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
        endif()
    endif()
endif()

if(UNRARUN_BUILD_TESTS)
    enable_language(C)
    enable_testing()
    add_subdirectory(tests)
endif()

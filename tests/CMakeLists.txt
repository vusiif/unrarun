function(unrarun_add_test target_name source_file)
    add_executable(${target_name} ${source_file})
    target_link_libraries(${target_name} PRIVATE unrarun::unrarun)
    target_include_directories(${target_name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src
    )
    target_compile_definitions(${target_name} PRIVATE
        UNRARUN_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
    )
    set_target_properties(${target_name} PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /permissive- /utf-8)
    else()
        target_compile_options(${target_name} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
        )
        target_compile_definitions(${target_name} PRIVATE
            $<$<CONFIG:Debug>:_GLIBCXX_ASSERTIONS>
        )
        if(UNRARUN_ENABLE_UBSAN_TRAP)
            target_compile_options(${target_name} PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
            target_link_options(${target_name} PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
        endif()
    endif()
    add_test(NAME ${target_name} COMMAND ${target_name})
endfunction()

unrarun_add_test(test_smoke unit/test_smoke.cpp)
unrarun_add_test(test_core unit/test_core.cpp)
unrarun_add_test(test_io unit/test_io.cpp)
unrarun_add_test(test_crypto unit/test_crypto.cpp)
unrarun_add_test(test_crypto_rar4 unit/test_crypto_rar4.cpp)
unrarun_add_test(test_crypto_simd unit/test_crypto_simd.cpp)
unrarun_add_test(test_hardening unit/test_hardening.cpp)
unrarun_add_test(test_security_boundaries unit/test_security_boundaries.cpp)
unrarun_add_test(test_rar4_security unit/test_rar4_security.cpp)
unrarun_add_test(test_parallel unit/test_parallel.cpp)
unrarun_add_test(test_rar4 integration/test_rar4.cpp)
unrarun_add_test(test_rar5_unencrypted integration/test_rar5_unencrypted.cpp)
unrarun_add_test(test_rar5_encrypted integration/test_rar5_encrypted.cpp)

add_executable(test_c_api unit/test_c_api.c)
target_link_libraries(test_c_api PRIVATE unrarun::unrarun)
set_target_properties(test_c_api PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    LINKER_LANGUAGE CXX
)
if(EXISTS "${CMAKE_SOURCE_DIR}/third_party/rarchive/tests/data/rar4/lz.rar")
    target_compile_definitions(test_c_api PRIVATE
        UNRARUN_TEST_ARCHIVE_PATH="${CMAKE_SOURCE_DIR}/third_party/rarchive/tests/data/rar4/lz.rar"
    )
endif()
if(MSVC)
    target_compile_options(test_c_api PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(test_c_api PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
    if(UNRARUN_ENABLE_UBSAN_TRAP)
        target_compile_options(test_c_api PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
        target_link_options(test_c_api PRIVATE -fsanitize=undefined -fsanitize-trap=undefined)
    endif()
endif()
add_test(NAME test_c_api COMMAND test_c_api)

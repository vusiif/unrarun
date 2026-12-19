// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace unrarun::test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}

struct Registrar {
    Registrar(std::string name, std::function<void()> fn) {
        registry().push_back(TestCase{std::move(name), std::move(fn)});
    }
};

struct Failure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

inline void fail(std::string_view expr, const char* file, int line, std::string_view detail = {}) {
    std::ostringstream oss;
    oss << file << ":" << line << ": assertion failed: " << expr;
    if (!detail.empty()) {
        oss << " (" << detail << ")";
    }
    throw Failure(oss.str());
}

inline std::filesystem::path source_root() {
#ifdef UNRARUN_SOURCE_DIR
    return std::filesystem::path(UNRARUN_SOURCE_DIR);
#else
    return std::filesystem::current_path();
#endif
}

inline std::filesystem::path rarchive_data_dir() {
    return source_root() / "third_party" / "rarchive" / "tests" / "data";
}

inline std::vector<std::byte> read_file_bytes(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        throw Failure("failed to open fixture file: " + path.string());
    }
    const auto sz = ifs.tellg();
    ifs.seekg(0, std::ios::beg);
    std::vector<std::byte> out(static_cast<std::size_t>(sz));
    if (sz > 0) {
        ifs.read(reinterpret_cast<char*>(out.data()), sz);
        if (!ifs) {
            throw Failure("failed to read fixture file: " + path.string());
        }
    }
    return out;
}

inline int run_all() {
    int passed = 0;
    int failed = 0;
    for (const auto& tc : registry()) {
        try {
            tc.fn();
            ++passed;
        } catch (const std::exception& ex) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << ": " << ex.what() << "\n";
        }
    }
    std::cout << "[SUMMARY] passed=" << passed << " failed=" << failed << "\n";
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace unrarun::test

#define UNRARUN_TEST_CAT_IMPL(a, b) a##b
#define UNRARUN_TEST_CAT(a, b) UNRARUN_TEST_CAT_IMPL(a, b)

#define TEST_CASE(name)                                                                            \
    static void UNRARUN_TEST_CAT(unrarun_test_fn_, __LINE__)();                                    \
    static const ::unrarun::test::Registrar UNRARUN_TEST_CAT(unrarun_test_reg_, __LINE__)(         \
        (name), &UNRARUN_TEST_CAT(unrarun_test_fn_, __LINE__));                                    \
    static void UNRARUN_TEST_CAT(unrarun_test_fn_, __LINE__)()

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            ::unrarun::test::fail(#cond, __FILE__, __LINE__);                                      \
        }                                                                                          \
    } while (false)

#define CHECK_EQ(lhs, rhs)                                                                         \
    do {                                                                                           \
        const auto& _unrarun_lhs = (lhs);                                                          \
        const auto& _unrarun_rhs = (rhs);                                                          \
        if (!(_unrarun_lhs == _unrarun_rhs)) {                                                     \
            ::unrarun::test::fail(#lhs " == " #rhs, __FILE__, __LINE__);                           \
        }                                                                                          \
    } while (false)

#define UNRARUN_TEST_MAIN()                                                                        \
    int main() {                                                                                   \
        return ::unrarun::test::run_all();                                                         \
    }

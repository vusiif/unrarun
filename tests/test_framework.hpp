// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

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

struct Skip : std::runtime_error {
    using std::runtime_error::runtime_error;
};

template <typename T>
inline void append_value(std::ostringstream& os, const T& v) {
    using U = std::remove_cvref_t<T>;
    if constexpr (std::is_same_v<U, ErrorCode>) {
        os << error_code_name(v);
    } else if constexpr (std::is_same_v<U, std::uint8_t> || std::is_same_v<U, std::int8_t>) {
        os << static_cast<int>(v);
    } else if constexpr (requires(std::ostringstream& s, const T& x) { s << x; }) {
        os << v;
    } else {
        os << "<unprintable>";
    }
}

inline void fail(std::string_view expr, const char* file, int line, std::string_view detail = {}) {
    std::ostringstream oss;
    oss << file << ":" << line << ": assertion failed: " << expr;
    if (!detail.empty()) {
        oss << " (" << detail << ")";
    }
    throw Failure(oss.str());
}

template <typename L, typename R>
inline void fail_eq(std::string_view expr, const L& lhs, const R& rhs, const char* file, int line) {
    std::ostringstream oss;
    oss << "lhs=";
    append_value(oss, lhs);
    oss << ", rhs=";
    append_value(oss, rhs);
    fail(expr, file, line, oss.str());
}

inline std::uint64_t current_pid() noexcept {
#ifdef _WIN32
    return static_cast<std::uint64_t>(::_getpid());
#else
    return static_cast<std::uint64_t>(::getpid());
#endif
}

class ScopedTempDir {
public:
    explicit ScopedTempDir(std::string_view prefix = "unrarun_test") {
        static std::atomic<std::uint64_t> counter{0};
        std::error_code ec;
        const auto base = std::filesystem::temp_directory_path(ec);
        if (ec) {
            throw Failure("failed to query temp_directory_path: " + ec.message());
        }
        const std::uint64_t pid = current_pid();
        for (int attempt = 0; attempt < 64; ++attempt) {
            const std::uint64_t id = counter.fetch_add(1u, std::memory_order_relaxed);
            std::string name(prefix);
            name += "_";
            name += std::to_string(pid);
            name += "_";
            name += std::to_string(id);
            auto candidate = base / name;
            std::error_code mk_ec;
            if (std::filesystem::create_directory(candidate, mk_ec)) {
                path_ = std::move(candidate);
                return;
            }
            if (mk_ec) {
                throw Failure("failed to create temp directory: " + mk_ec.message());
            }
        }
        throw Failure("failed to create unique temp directory after 64 attempts");
    }

    ~ScopedTempDir() noexcept {
        if (!path_.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path_, ec);
        }
    }

    ScopedTempDir(const ScopedTempDir&) = delete;
    ScopedTempDir& operator=(const ScopedTempDir&) = delete;

    ScopedTempDir(ScopedTempDir&& other) noexcept : path_(std::move(other.path_)) {
        other.path_.clear();
    }

    ScopedTempDir& operator=(ScopedTempDir&& other) noexcept {
        if (this != &other) {
            if (!path_.empty()) {
                std::error_code ec;
                std::filesystem::remove_all(path_, ec);
            }
            path_ = std::move(other.path_);
            other.path_.clear();
        }
        return *this;
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
};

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
    if (sz < 0) {
        throw Failure("failed to determine fixture file size: " + path.string());
    }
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
    int skipped = 0;
    int failed = 0;
    for (const auto& tc : registry()) {
        try {
            tc.fn();
            ++passed;
        } catch (const Skip& sk) {
            ++skipped;
            std::cout << "[SKIP] " << tc.name << ": " << sk.what() << "\n";
        } catch (const std::exception& ex) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << ": " << ex.what() << "\n";
        } catch (...) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << ": unknown exception\n";
        }
    }
    std::cout << "[SUMMARY] passed=" << passed << " skipped=" << skipped << " failed=" << failed << "\n";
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

#define SKIP(reason)                                                                               \
    do {                                                                                           \
        throw ::unrarun::test::Skip(std::string(reason));                                          \
    } while (false)

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            ::unrarun::test::fail(#cond, __FILE__, __LINE__);                                      \
        }                                                                                          \
    } while (false)

#define CHECK_EQ(lhs, rhs)                                                                         \
    do {                                                                                           \
        const auto& unrarun_lhs_ = (lhs);                                                          \
        const auto& unrarun_rhs_ = (rhs);                                                          \
        if (!(unrarun_lhs_ == unrarun_rhs_)) {                                                     \
            ::unrarun::test::fail_eq(#lhs " == " #rhs, unrarun_lhs_, unrarun_rhs_, __FILE__, __LINE__); \
        }                                                                                          \
    } while (false)

#define UNRARUN_TEST_MAIN()                                                                        \
    int main() {                                                                                   \
        return ::unrarun::test::run_all();                                                         \
    }

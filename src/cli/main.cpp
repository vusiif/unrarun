// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/unrarun.hpp>

#include "crypto/secure_zero.hpp"

#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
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
#include <shellapi.h>
#endif

namespace {

void print_usage() {
    std::cerr
        << "unrarun-cli " << unrarun::version_string() << " (GPL-3.0-or-later)\n"
        << "Usage:\n"
        << "  unrarun-cli -h | --help\n"
        << "  unrarun-cli l [options] [--] <archive>\n"
        << "  unrarun-cli t [options] [--] <archive>\n"
        << "  unrarun-cli x [options] [-f] [--] <archive> <dest_dir>\n"
        << "Options:\n"
        << "  -p <password>       Supply decryption password\n"
        << "  -p<password>        Supply decryption password inline\n"
        << "  -p-                 Read decryption password line from stdin\n"
        << "  --max-dict <bytes>  Maximum allowed dictionary size\n"
        << "  --max-ppmd <bytes>  Maximum allowed PPMd arena size (RAR3/4)\n"
        << "  --max-entry <bytes> Maximum allowed unpacked bytes per entry\n"
        << "  --max-total <bytes> Maximum allowed total unpacked bytes\n"
        << "  -j <N>, --threads <N> Worker threads for t/x (0=auto, 1=default, max 64)\n"
        << "  -f                    Overwrite existing destination files (x only)\n"
        << "  -h, --help          Show this help message\n"
        << "  --                  Treat remaining arguments as positional paths\n";
}

#ifdef _WIN32
struct ConsoleCpGuard {
    UINT prev_cp = GetConsoleOutputCP();
    bool active = false;

    ConsoleCpGuard() {
        if (prev_cp != 0 && prev_cp != CP_UTF8) {
            active = (SetConsoleOutputCP(CP_UTF8) != 0);
        }
    }
    ~ConsoleCpGuard() {
        if (active) {
            (void)SetConsoleOutputCP(prev_cp);
        }
    }
    ConsoleCpGuard(const ConsoleCpGuard&) = delete;
    ConsoleCpGuard& operator=(const ConsoleCpGuard&) = delete;
};
#endif

struct PasswordWipeGuard {
    std::optional<std::string>& password;

    explicit PasswordWipeGuard(std::optional<std::string>& pw) noexcept : password(pw) {}

    ~PasswordWipeGuard() {
        if (password.has_value()) {
            unrarun::detail::secure_wipe(*password);
        }
    }
    PasswordWipeGuard(const PasswordWipeGuard&) = delete;
    PasswordWipeGuard& operator=(const PasswordWipeGuard&) = delete;
};

bool parse_u64(std::string_view text, std::uint64_t& out) noexcept {
    if (text.empty()) {
        return false;
    }
    const char* begin = text.data();
    const char* end = text.data() + text.size();
    std::uint64_t value = 0;
    const auto [ptr, ec] = std::from_chars(begin, end, value);
    if (ec != std::errc{} || ptr != end) {
        return false;
    }
    out = value;
    return true;
}

std::filesystem::path path_from_utf8(std::string_view s) {
#ifdef _WIN32
    const std::u8string u8(reinterpret_cast<const char8_t*>(s.data()), s.size());
    return std::filesystem::path(u8);
#else
    return std::filesystem::path(s);
#endif
}

std::optional<std::vector<std::string>> get_utf8_args(int argc, char* argv[]) {
    std::vector<std::string> out;
#ifdef _WIN32
    (void)argc;
    (void)argv;
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv != nullptr) {
        struct LocalFreeGuard {
            LPWSTR* ptr;
            ~LocalFreeGuard() {
                if (ptr != nullptr) {
                    (void)LocalFree(ptr);
                }
            }
        } guard{wargv};

        out.reserve(static_cast<std::size_t>(wargc));
        for (int i = 0; i < wargc; ++i) {
            const int needed = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
            if (needed <= 0) {
                std::cerr << "Error: failed to convert command-line argument to UTF-8\n";
                return std::nullopt;
            }
            if (needed == 1) {
                out.emplace_back();
                continue;
            }
            std::string s(static_cast<std::size_t>(needed - 1), '\0');
            const int written = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, s.data(), needed, nullptr, nullptr);
            if (written <= 0) {
                std::cerr << "Error: failed to convert command-line argument to UTF-8\n";
                return std::nullopt;
            }
            if (written < needed) {
                s.resize(static_cast<std::size_t>(written - 1));
            }
            out.push_back(std::move(s));
        }
        return out;
    }
#endif
    out.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        out.emplace_back(argv[i]);
    }
    return out;
}

} // namespace

int main(int argc, char* argv[]) {
    try {
#ifdef _WIN32
        ConsoleCpGuard console_cp_guard;
#endif
        const auto args_opt = get_utf8_args(argc, argv);
        if (!args_opt.has_value()) {
            return EXIT_FAILURE;
        }
        const auto& args = *args_opt;

        if (args.size() >= 2 && (args[1] == "-h" || args[1] == "--help")) {
            print_usage();
            return EXIT_SUCCESS;
        }
        if (args.size() < 3) {
            print_usage();
            return EXIT_FAILURE;
        }

        const std::string_view cmd = args[1];
        unrarun::OpenOptions open_opts;
        PasswordWipeGuard password_guard{open_opts.password};
        unrarun::ExtractOptions extract_opts;
        std::vector<std::string_view> positional;

        auto set_password = [&](std::string value) {
            if (open_opts.password.has_value()) {
                unrarun::detail::secure_wipe(*open_opts.password);
            }
            open_opts.password = std::move(value);
        };

        bool end_of_options = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            const std::string_view arg = args[i];
            if (end_of_options) {
                positional.push_back(arg);
                continue;
            }
            if (arg == "--") {
                end_of_options = true;
            } else if (arg == "-h" || arg == "--help") {
                print_usage();
                return EXIT_SUCCESS;
            } else if (arg == "-p-") {
                std::string line;
                if (!std::getline(std::cin, line)) {
                    unrarun::detail::secure_wipe(line);
                    std::cerr << "Error: failed to read password from stdin\n";
                    return EXIT_FAILURE;
                }
                while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
                    line.pop_back();
                }
                set_password(std::move(line));
                unrarun::detail::secure_wipe(line);
            } else if (arg == "-p") {
                if (i + 1 >= args.size()) {
                    std::cerr << "Error: missing argument for -p\n";
                    return EXIT_FAILURE;
                }
                set_password(args[++i]);
            } else if (arg.starts_with("-p") && arg.size() > 2) {
                set_password(std::string(arg.substr(2)));
            } else if (arg == "--max-dict" || arg == "--max-ppmd" || arg == "--max-entry" || arg == "--max-total") {
                if (i + 1 >= args.size()) {
                    std::cerr << "Error: missing argument for " << arg << "\n";
                    return EXIT_FAILURE;
                }
                const std::string_view val_str = args[++i];
                std::uint64_t val = 0;
                if (!parse_u64(val_str, val)) {
                    std::cerr << "Error: invalid unsigned integer for " << arg << ": " << val_str << "\n";
                    return EXIT_FAILURE;
                }
                if (arg == "--max-dict") {
                    open_opts.limits.max_dictionary_bytes = val;
                } else if (arg == "--max-ppmd") {
                    if (val > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
                        std::cerr << "Error: value out of range for --max-ppmd: " << val_str << "\n";
                        return EXIT_FAILURE;
                    }
                    open_opts.limits.max_ppmd_memory_bytes = static_cast<std::size_t>(val);
                } else if (arg == "--max-entry") {
                    open_opts.limits.max_entry_unpacked_bytes = val;
                } else {
                    open_opts.limits.max_total_unpacked_bytes = val;
                }
            } else if (arg == "-j" || arg == "--threads" || (arg.starts_with("-j") && arg.size() > 2)) {
                std::string_view val_str;
                if (arg.starts_with("-j") && arg.size() > 2) {
                    val_str = arg.substr(2);
                } else {
                    if (i + 1 >= args.size()) {
                        std::cerr << "Error: missing argument for " << arg << "\n";
                        return EXIT_FAILURE;
                    }
                    val_str = args[++i];
                }
                std::uint64_t val = 0;
                if (!parse_u64(val_str, val) || val > 64u) {
                    std::cerr << "Error: invalid thread count (expected 0..64): " << val_str << "\n";
                    return EXIT_FAILURE;
                }
                extract_opts.threads = static_cast<std::uint32_t>(val);
            } else if (arg == "-f") {
                extract_opts.overwrite_existing = true;
            } else if (arg.size() > 1 && arg.front() == '-') {
                std::cerr << "Error: unknown option: " << arg << "\n";
                print_usage();
                return EXIT_FAILURE;
            } else {
                positional.push_back(arg);
            }
        }

        if ((cmd == "l" || cmd == "t") && positional.size() != 1) {
            print_usage();
            return EXIT_FAILURE;
        }
        if (cmd == "x" && positional.size() != 2) {
            print_usage();
            return EXIT_FAILURE;
        }
        if (cmd != "l" && cmd != "t" && cmd != "x") {
            print_usage();
            return EXIT_FAILURE;
        }

        auto arch_res = unrarun::Archive::open(path_from_utf8(positional[0]), open_opts);
        if (!arch_res) {
            std::cerr << "Error [" << unrarun::error_code_name(arch_res.error().code) << "]: "
                      << arch_res.error().message << "\n";
            return EXIT_FAILURE;
        }
        auto& arch = *arch_res;

        if (cmd == "l") {
            const char* fmt_name = (arch.format() == unrarun::ArchiveFormat::Rar4) ? "RAR4" : "RAR5";
            std::cout << "Format: " << fmt_name
                      << " | Volumes: " << arch.volume_count()
                      << " | Solid: " << (arch.is_solid() ? "yes" : "no")
                      << " | Encrypted headers: " << (arch.has_encrypted_headers() ? "yes" : "no")
                      << "\n";
            for (std::size_t i = 0; i < arch.entries().size(); ++i) {
                const auto& e = arch.entries()[i];
                std::cout << (e.is_link ? 'L' : (e.is_directory ? 'D' : '-'))
                          << (e.is_encrypted ? '*' : ' ')
                          << " m" << static_cast<int>(e.method)
                          << " " << e.unpacked_size
                          << "\t" << e.name << "\n";
            }
            return EXIT_SUCCESS;
        }

        if (cmd == "t") {
            if (auto r = arch.test_all(extract_opts); !r) {
                std::cerr << "Test failed [" << unrarun::error_code_name(r.error().code) << "]: "
                          << r.error().message << "\n";
                return EXIT_FAILURE;
            }
            std::cout << "OK (" << arch.entries().size() << " entries verified)\n";
            return EXIT_SUCCESS;
        }

        if (auto r = arch.extract_all(path_from_utf8(positional[1]), extract_opts); !r) {
            std::cerr << "Extract failed [" << unrarun::error_code_name(r.error().code) << "]: "
                      << r.error().message << "\n";
            return EXIT_FAILURE;
        }

        std::size_t skipped_links = 0;
        for (const auto& e : arch.entries()) {
            if (e.is_link) {
                ++skipped_links;
            }
        }
        if (skipped_links > 0) {
            std::cout << "Extracted " << (arch.entries().size() - skipped_links)
                      << " entries (" << skipped_links << " links skipped)\n";
        } else {
            std::cout << "Extracted " << arch.entries().size() << " entries\n";
        }
        return EXIT_SUCCESS;
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << "\n";
        return EXIT_FAILURE;
    }
}

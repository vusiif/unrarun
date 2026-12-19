// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/unrarun.hpp>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>

namespace {

void print_usage() {
    std::cerr
        << "unrarun-cli " << unrarun::version_string() << " (GPL-3.0-or-later)\n"
        << "Usage:\n"
        << "  unrarun-cli l [-p <password>] <archive>\n"
        << "  unrarun-cli t [-p <password>] <archive>\n"
        << "  unrarun-cli x [-p <password>] [-f] <archive> <dest_dir>\n";
}

std::filesystem::path path_from_utf8(std::string_view s) {
    const std::u8string u8(reinterpret_cast<const char8_t*>(s.data()), s.size());
    return std::filesystem::path(u8);
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage();
        return EXIT_FAILURE;
    }

    const std::string_view cmd = argv[1];
    unrarun::OpenOptions open_opts;
    unrarun::ExtractOptions extract_opts;
    std::vector<std::string_view> positional;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "-p" && i + 1 < argc) {
            open_opts.password = std::string(argv[++i]);
        } else if (arg.starts_with("-p") && arg.size() > 2) {
            open_opts.password = std::string(arg.substr(2));
        } else if (arg == "-f") {
            extract_opts.overwrite_existing = true;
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
        std::cout << "Volumes: " << arch.volume_count()
                  << " | Solid: " << (arch.is_solid() ? "yes" : "no")
                  << " | Encrypted headers: " << (arch.has_encrypted_headers() ? "yes" : "no")
                  << "\n";
        for (std::size_t i = 0; i < arch.entries().size(); ++i) {
            const auto& e = arch.entries()[i];
            std::cout << (e.is_directory ? 'D' : (e.is_link ? 'L' : '-'))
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
    std::cout << "Extracted " << arch.entries().size() << " entries\n";
    return EXIT_SUCCESS;
}

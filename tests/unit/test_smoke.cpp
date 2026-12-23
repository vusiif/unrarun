// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include <unrarun/unrarun.hpp>

TEST_CASE("version_string_matches_constants") {
    CHECK_EQ(unrarun::version_string(), "0.2.1");
    CHECK_EQ(unrarun::kVersionMajor, 0u);
    CHECK_EQ(unrarun::kVersionMinor, 2u);
    CHECK_EQ(unrarun::kVersionPatch, 1u);
}

TEST_CASE("error_code_names_non_empty") {
    CHECK_EQ(unrarun::error_code_name(unrarun::ErrorCode::Ok), "Ok");
    CHECK_EQ(unrarun::error_code_name(unrarun::ErrorCode::WrongPassword), "WrongPassword");
    CHECK_EQ(unrarun::error_code_name(unrarun::ErrorCode::ChecksumMismatch), "ChecksumMismatch");
}

TEST_CASE("fixture_directory_accessible_when_present") {
    const auto dir = unrarun::test::rarchive_data_dir();
    if (!std::filesystem::exists(dir)) {
        SKIP("third_party/rarchive/tests/data fixtures not present");
    }
    CHECK(std::filesystem::exists(dir / "generated" / "enc-files.rar"));
    CHECK(std::filesystem::exists(dir / "generated" / "enc-solid-headers.rar"));
    CHECK(std::filesystem::exists(dir / "volumes" / "vol-pw-b2.part1.rar"));
}

UNRARUN_TEST_MAIN()

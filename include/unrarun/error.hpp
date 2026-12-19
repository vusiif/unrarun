// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace unrarun {

enum class ErrorCode : std::uint32_t {
    Ok = 0,
    IoError,
    UnexpectedEof,
    NotRarArchive,
    UnsupportedFormat,
    UnsupportedFeature,
    CorruptHeader,
    CorruptData,
    ChecksumMismatch,
    PasswordRequired,
    WrongPassword,
    MissingVolume,
    LimitExceeded,
    InvalidPath,
    InvalidArgument,
    Cancelled,
};

struct Error {
    ErrorCode code = ErrorCode::Ok;
    std::string message;

    [[nodiscard]] bool operator==(const Error&) const = default;
};

[[nodiscard]] std::string_view error_code_name(ErrorCode code) noexcept;

[[nodiscard]] inline Error make_error(ErrorCode code, std::string message) {
    return Error{code, std::move(message)};
}

template <typename T>
using Result = std::expected<T, Error>;

using VoidResult = std::expected<void, Error>;

} // namespace unrarun

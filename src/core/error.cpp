// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/error.hpp>

namespace unrarun {

std::string_view error_code_name(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok: return "Ok";
        case ErrorCode::IoError: return "IoError";
        case ErrorCode::UnexpectedEof: return "UnexpectedEof";
        case ErrorCode::NotRarArchive: return "NotRarArchive";
        case ErrorCode::UnsupportedFormat: return "UnsupportedFormat";
        case ErrorCode::UnsupportedFeature: return "UnsupportedFeature";
        case ErrorCode::CorruptHeader: return "CorruptHeader";
        case ErrorCode::CorruptData: return "CorruptData";
        case ErrorCode::ChecksumMismatch: return "ChecksumMismatch";
        case ErrorCode::PasswordRequired: return "PasswordRequired";
        case ErrorCode::WrongPassword: return "WrongPassword";
        case ErrorCode::MissingVolume: return "MissingVolume";
        case ErrorCode::LimitExceeded: return "LimitExceeded";
        case ErrorCode::InvalidPath: return "InvalidPath";
        case ErrorCode::InvalidArgument: return "InvalidArgument";
        case ErrorCode::Cancelled: return "Cancelled";
    }
    return "Unknown";
}

} // namespace unrarun

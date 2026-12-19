// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/stream.hpp>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <limits>

namespace unrarun {

VoidResult SeekableStream::read_exact(std::span<std::byte> out) {
    std::size_t total = 0;
    while (total < out.size()) {
        auto got = read(out.subspan(total));
        if (!got) {
            return std::unexpected(got.error());
        }
        if (*got == 0) {
            return std::unexpected(make_error(ErrorCode::UnexpectedEof, "unexpected end of stream"));
        }
        total += *got;
    }
    return {};
}

MemoryStream::MemoryStream(std::vector<std::byte> data)
    : owned_(std::move(data)), view_(owned_), owned_mode_(true) {}

MemoryStream::MemoryStream(std::span<const std::byte> borrowed)
    : view_(borrowed), owned_mode_(false) {}

MemoryStream::MemoryStream(const MemoryStream& other)
    : owned_(other.owned_),
      view_(other.owned_mode_ ? std::span<const std::byte>(owned_) : other.view_),
      pos_(other.pos_),
      owned_mode_(other.owned_mode_) {}

MemoryStream& MemoryStream::operator=(const MemoryStream& other) {
    if (this != &other) {
        owned_ = other.owned_;
        owned_mode_ = other.owned_mode_;
        view_ = owned_mode_ ? std::span<const std::byte>(owned_) : other.view_;
        pos_ = other.pos_;
    }
    return *this;
}

MemoryStream::MemoryStream(MemoryStream&& other) noexcept
    : owned_(std::move(other.owned_)),
      view_(other.owned_mode_ ? std::span<const std::byte>(owned_) : other.view_),
      pos_(other.pos_),
      owned_mode_(other.owned_mode_) {
    other.view_ = {};
    other.pos_ = 0;
    other.owned_mode_ = false;
}

MemoryStream& MemoryStream::operator=(MemoryStream&& other) noexcept {
    if (this != &other) {
        owned_ = std::move(other.owned_);
        owned_mode_ = other.owned_mode_;
        view_ = owned_mode_ ? std::span<const std::byte>(owned_) : other.view_;
        pos_ = other.pos_;
        other.view_ = {};
        other.pos_ = 0;
        other.owned_mode_ = false;
    }
    return *this;
}

Result<std::size_t> MemoryStream::read(std::span<std::byte> out) {
    if (pos_ >= view_.size() || out.empty()) {
        return std::size_t{0};
    }
    const std::size_t avail = view_.size() - static_cast<std::size_t>(pos_);
    const std::size_t n = std::min(avail, out.size());
    std::memcpy(out.data(), view_.data() + pos_, n);
    pos_ += n;
    return n;
}

VoidResult MemoryStream::seek(std::uint64_t offset) {
    if (offset > view_.size()) {
        return std::unexpected(make_error(ErrorCode::IoError, "seek past end of memory stream"));
    }
    pos_ = offset;
    return {};
}

Result<std::uint64_t> MemoryStream::tell() const {
    return pos_;
}

Result<std::uint64_t> MemoryStream::size() const {
    return static_cast<std::uint64_t>(view_.size());
}

struct FileStream::Impl {
    std::ifstream file;
    std::uint64_t file_size = 0;
    std::uint64_t pos = 0;
};

FileStream::FileStream(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
FileStream::~FileStream() = default;
FileStream::FileStream(FileStream&&) noexcept = default;
FileStream& FileStream::operator=(FileStream&&) noexcept = default;

Result<std::unique_ptr<FileStream>> FileStream::open(const std::filesystem::path& path) {
    std::error_code ec;
    const auto fsize = std::filesystem::file_size(path, ec);
    if (ec) {
        return std::unexpected(make_error(ErrorCode::IoError, "failed to stat file: " + ec.message()));
    }
    auto impl = std::make_unique<Impl>();
    impl->file.open(path, std::ios::binary);
    if (!impl->file.is_open()) {
        return std::unexpected(make_error(ErrorCode::IoError, "failed to open file"));
    }
    impl->file_size = static_cast<std::uint64_t>(fsize);
    impl->pos = 0;
    return std::unique_ptr<FileStream>(new FileStream(std::move(impl)));
}

Result<std::size_t> FileStream::read(std::span<std::byte> out) {
    if (out.empty() || impl_->pos >= impl_->file_size) {
        return std::size_t{0};
    }
    const std::uint64_t rem = impl_->file_size - impl_->pos;
    const std::size_t max_chunk = static_cast<std::size_t>(
        std::min<std::uint64_t>(rem, static_cast<std::uint64_t>(std::numeric_limits<std::streamsize>::max())));
    const std::size_t want = std::min(out.size(), max_chunk);

    impl_->file.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(want));
    const auto got = static_cast<std::size_t>(impl_->file.gcount());
    if (impl_->file.bad() || (impl_->file.fail() && !impl_->file.eof())) {
        return std::unexpected(make_error(ErrorCode::IoError, "file read failed"));
    }
    if (impl_->file.eof()) {
        impl_->file.clear();
    }
    impl_->pos += got;
    return got;
}

VoidResult FileStream::seek(std::uint64_t offset) {
    if (offset > impl_->file_size) {
        return std::unexpected(make_error(ErrorCode::IoError, "seek past end of file"));
    }
    if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max())) {
        return std::unexpected(make_error(ErrorCode::IoError, "seek offset exceeds streamoff range"));
    }
    impl_->file.clear();
    impl_->file.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (impl_->file.fail()) {
        return std::unexpected(make_error(ErrorCode::IoError, "file seek failed"));
    }
    impl_->pos = offset;
    return {};
}

Result<std::uint64_t> FileStream::tell() const {
    return impl_->pos;
}

Result<std::uint64_t> FileStream::size() const {
    return impl_->file_size;
}

VectorSink::VectorSink(std::size_t reserve_bytes) {
    if (reserve_bytes > 0) {
        data_.reserve(reserve_bytes);
    }
}

VoidResult VectorSink::write(std::span<const std::byte> data) {
    data_.insert(data_.end(), data.begin(), data.end());
    return {};
}

} // namespace unrarun

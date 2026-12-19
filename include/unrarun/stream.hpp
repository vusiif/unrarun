// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace unrarun {

class SeekableStream {
public:
    virtual ~SeekableStream() = default;

    [[nodiscard]] virtual Result<std::size_t> read(std::span<std::byte> out) = 0;
    [[nodiscard]] virtual VoidResult seek(std::uint64_t offset) = 0;
    [[nodiscard]] virtual Result<std::uint64_t> tell() const = 0;
    [[nodiscard]] virtual Result<std::uint64_t> size() const = 0;

    [[nodiscard]] VoidResult read_exact(std::span<std::byte> out);
};

class MemoryStream final : public SeekableStream {
public:
    explicit MemoryStream(std::vector<std::byte> data);
    explicit MemoryStream(std::span<const std::byte> borrowed);
    MemoryStream(const MemoryStream& other);
    MemoryStream& operator=(const MemoryStream& other);
    MemoryStream(MemoryStream&& other) noexcept;
    MemoryStream& operator=(MemoryStream&& other) noexcept;

    [[nodiscard]] Result<std::size_t> read(std::span<std::byte> out) override;
    [[nodiscard]] VoidResult seek(std::uint64_t offset) override;
    [[nodiscard]] Result<std::uint64_t> tell() const override;
    [[nodiscard]] Result<std::uint64_t> size() const override;

private:
    std::vector<std::byte> owned_;
    std::span<const std::byte> view_;
    std::uint64_t pos_ = 0;
    bool owned_mode_ = false;
};

class FileStream final : public SeekableStream {
public:
    [[nodiscard]] static Result<std::unique_ptr<FileStream>> open(const std::filesystem::path& path);
    ~FileStream() override;

    FileStream(const FileStream&) = delete;
    FileStream& operator=(const FileStream&) = delete;
    FileStream(FileStream&&) noexcept;
    FileStream& operator=(FileStream&&) noexcept;

    [[nodiscard]] Result<std::size_t> read(std::span<std::byte> out) override;
    [[nodiscard]] VoidResult seek(std::uint64_t offset) override;
    [[nodiscard]] Result<std::uint64_t> tell() const override;
    [[nodiscard]] Result<std::uint64_t> size() const override;

private:
    struct Impl;
    explicit FileStream(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

class Sink {
public:
    virtual ~Sink() = default;
    [[nodiscard]] virtual VoidResult write(std::span<const std::byte> data) = 0;
};

class VectorSink final : public Sink {
public:
    explicit VectorSink(std::size_t reserve_bytes = 0);
    [[nodiscard]] VoidResult write(std::span<const std::byte> data) override;

    [[nodiscard]] const std::vector<std::byte>& data() const noexcept { return data_; }
    [[nodiscard]] std::vector<std::byte> take() noexcept { return std::move(data_); }

private:
    std::vector<std::byte> data_;
};

} // namespace unrarun

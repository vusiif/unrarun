// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

/// Streaming BLAKE2sp (8-way parallel BLAKE2s tree, 32-byte digest) as used by RAR5.
class Blake2spHasher {
public:
    Blake2spHasher() noexcept;

    void reset() noexcept;
    void update(std::span<const std::uint8_t> data) noexcept;
    void update(std::span<const std::byte> data) noexcept {
        update(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data.data()), data.size()));
    }

    /// Finalizes and returns the 32-byte BLAKE2sp digest without mutating this instance.
    [[nodiscard]] std::array<std::uint8_t, 32> finalize() const noexcept;

private:
    struct LeafState {
        std::array<std::uint32_t, 8> h{};
        std::uint64_t t = 0;
        std::array<std::uint8_t, 64> buf{};
        std::size_t len = 0;
        bool last_node = false;

        void init(std::uint32_t node_offset, std::uint8_t node_depth, bool is_last_node) noexcept;
        void compress(const std::array<std::uint8_t, 64>& block, bool is_last) noexcept;
        void update(std::span<const std::uint8_t> data) noexcept;
        [[nodiscard]] std::array<std::uint8_t, 32> finish() const noexcept;
    };

    std::array<LeafState, 8> leaves_{};
    std::size_t stripe_pos_ = 0;
};

/// Plain RFC 7693 BLAKE2s-256 helper (used for unit-test vector verification).
[[nodiscard]] std::array<std::uint8_t, 32> blake2s_256(std::span<const std::uint8_t> data) noexcept;

} // namespace unrarun::detail

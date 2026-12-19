// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/rar_legacy_crypto.hpp"

#include "core/endian.hpp"
#include "crypto/crc32.hpp"
#include "crypto/crypto_backend.hpp"
#include "crypto/secure_zero.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <utility>

namespace unrarun::detail {

namespace {

constexpr std::array<std::uint32_t, 256> make_crc32_table() noexcept {
    std::array<std::uint32_t, 256> table{};
    for (std::uint32_t i = 0; i < 256u; ++i) {
        std::uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = ((c & 1u) != 0u) ? (0xEDB88320u ^ (c >> 1u)) : (c >> 1u);
        }
        table[i] = c;
    }
    return table;
}

inline constexpr std::array<std::uint32_t, 256> kCrc32Table = make_crc32_table();

inline constexpr std::array<std::uint8_t, 256> kRar20InitSubstTable = {
    215, 19, 149, 35, 73, 197, 192, 205, 249, 28, 16, 119, 48, 221, 2, 42,
    232, 1, 177, 233, 14, 88, 219, 25, 223, 195, 244, 90, 87, 239, 153, 137,
    255, 199, 147, 70, 92, 66, 246, 13, 216, 40, 62, 29, 217, 230, 86, 6,
    71, 24, 171, 196, 101, 113, 218, 123, 93, 91, 163, 178, 202, 67, 44, 235,
    107, 250, 75, 234, 49, 167, 125, 211, 83, 114, 157, 144, 32, 193, 143, 36,
    158, 124, 247, 187, 89, 214, 141, 47, 121, 228, 61, 130, 213, 194, 174, 251,
    97, 110, 54, 229, 115, 57, 152, 94, 105, 243, 212, 55, 209, 245, 63, 11,
    164, 200, 31, 156, 81, 176, 227, 21, 76, 99, 139, 188, 127, 17, 248, 51,
    207, 120, 189, 210, 8, 226, 41, 72, 183, 203, 135, 165, 166, 60, 98, 7,
    122, 38, 155, 170, 69, 172, 252, 238, 39, 134, 59, 128, 236, 27, 240, 80,
    131, 3, 85, 206, 145, 79, 154, 142, 159, 220, 201, 133, 74, 64, 20, 129,
    224, 185, 138, 103, 173, 182, 43, 34, 254, 82, 198, 151, 231, 180, 58, 10,
    118, 26, 102, 12, 50, 132, 22, 191, 136, 111, 162, 179, 45, 4, 148, 108,
    161, 56, 78, 126, 242, 222, 15, 175, 146, 23, 33, 241, 181, 190, 77, 225,
    0, 46, 169, 186, 68, 95, 237, 65, 53, 208, 253, 168, 9, 18, 100, 52,
    116, 184, 160, 96, 109, 37, 30, 106, 140, 104, 150, 5, 204, 117, 112, 84,
};

inline constexpr std::array<std::uint32_t, 4> kRar20InitKey = {
    0xD3A3B879u, 0x3F6D12F7u, 0x7515A235u, 0xA4E7F123u,
};

inline void write_block_le(
    std::span<std::uint8_t, 16> block,
    std::uint32_t a,
    std::uint32_t b,
    std::uint32_t c,
    std::uint32_t d) noexcept {
    write_le32_u8(block.data() + 0, a);
    write_le32_u8(block.data() + 4, b);
    write_le32_u8(block.data() + 8, c);
    write_le32_u8(block.data() + 12, d);
}

} // namespace

// ---------------------------------------------------------------------------
// Rar15Decryptor
// ---------------------------------------------------------------------------

Rar15Decryptor::Rar15Decryptor(std::span<const std::uint8_t> password) noexcept {
    auto pw = clamp_rar5_password(password);
    for (std::size_t i = 0; i < pw.size(); ++i) {
        if (pw[i] == 0u) {
            pw = pw.first(i);
            break;
        }
    }

    const std::uint32_t password_crc = ~crc32_bytes(pw);
    key_[0] = static_cast<std::uint16_t>(password_crc & 0xFFFFu);
    key_[1] = static_cast<std::uint16_t>((password_crc >> 16u) & 0xFFFFu);
    key_[2] = 0u;
    key_[3] = 0u;

    for (const std::uint8_t byte : pw) {
        const std::uint32_t crc = kCrc32Table[byte];
        key_[2] ^= static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(byte) ^ static_cast<std::uint16_t>(crc & 0xFFFFu));
        key_[3] = static_cast<std::uint16_t>(
            static_cast<std::uint32_t>(key_[3]) +
            static_cast<std::uint32_t>(byte) +
            ((crc >> 16u) & 0xFFFFu));
    }
}

Rar15Decryptor::~Rar15Decryptor() noexcept {
    secure_zero(key_.data(), sizeof(key_));
}

Rar15Decryptor::Rar15Decryptor(Rar15Decryptor&& other) noexcept
    : key_(other.key_) {
    secure_zero(other.key_.data(), sizeof(other.key_));
}

Rar15Decryptor& Rar15Decryptor::operator=(Rar15Decryptor&& other) noexcept {
    if (this != &other) {
        key_ = other.key_;
        secure_zero(other.key_.data(), sizeof(other.key_));
    }
    return *this;
}

std::uint8_t Rar15Decryptor::next_mask() noexcept {
    key_[0] = static_cast<std::uint16_t>(key_[0] + 0x1234u);
    const std::uint32_t crc = kCrc32Table[static_cast<std::uint8_t>((key_[0] & 0x01FEu) >> 1u)];
    key_[1] ^= static_cast<std::uint16_t>(crc & 0xFFFFu);
    key_[2] = static_cast<std::uint16_t>(
        static_cast<std::uint32_t>(key_[2]) - ((crc >> 16u) & 0xFFFFu));
    key_[0] ^= key_[2];
    key_[3] = static_cast<std::uint16_t>(std::rotr(key_[3], 1) ^ key_[1]);
    key_[3] = std::rotr(key_[3], 1);
    key_[0] ^= key_[3];
    return static_cast<std::uint8_t>(key_[0] >> 8u);
}

void Rar15Decryptor::decrypt_inplace(std::span<std::uint8_t> data) noexcept {
    for (std::uint8_t& byte : data) {
        byte ^= next_mask();
    }
}

void Rar15Decryptor::skip(std::uint64_t n) noexcept {
    for (std::uint64_t i = 0; i < n; ++i) {
        (void)next_mask();
    }
}

// ---------------------------------------------------------------------------
// Rar20Decryptor
// ---------------------------------------------------------------------------

Rar20Decryptor::Rar20Decryptor(std::span<const std::uint8_t> password) noexcept
    : key_(kRar20InitKey),
      subst_(kRar20InitSubstTable) {
    set_key(password);
}

Rar20Decryptor::~Rar20Decryptor() noexcept {
    secure_zero(key_.data(), sizeof(key_));
    secure_zero(subst_.data(), subst_.size());
}

Rar20Decryptor::Rar20Decryptor(Rar20Decryptor&& other) noexcept
    : key_(other.key_),
      subst_(other.subst_) {
    secure_zero(other.key_.data(), sizeof(other.key_));
    secure_zero(other.subst_.data(), other.subst_.size());
}

Rar20Decryptor& Rar20Decryptor::operator=(Rar20Decryptor&& other) noexcept {
    if (this != &other) {
        key_ = other.key_;
        subst_ = other.subst_;
        secure_zero(other.key_.data(), sizeof(other.key_));
        secure_zero(other.subst_.data(), other.subst_.size());
    }
    return *this;
}

void Rar20Decryptor::set_key(std::span<const std::uint8_t> password) noexcept {
    const auto pw = clamp_rar5_password(password);
    for (std::uint32_t j = 0; j < 256u; ++j) {
        const auto jb = static_cast<std::uint8_t>(j);
        for (std::size_t i = 0; i < pw.size(); i += 2) {
            const auto n1_index = static_cast<std::uint8_t>(pw[i] - jb);
            const std::uint8_t next = (i + 1 < pw.size()) ? pw[i + 1] : std::uint8_t{0};
            const auto n2_index = static_cast<std::uint8_t>(next + jb);
            auto n1 = static_cast<std::uint8_t>(kCrc32Table[n1_index] & 0xFFu);
            const auto n2 = static_cast<std::uint8_t>(kCrc32Table[n2_index] & 0xFFu);
            std::size_t k = 1;
            while (n1 != n2) {
                std::swap(
                    subst_[n1],
                    subst_[(static_cast<std::size_t>(n1) + i + k) & 0xFFu]);
                n1 = static_cast<std::uint8_t>(n1 + 1u);
                ++k;
            }
        }
    }

    // Valid UTF-8 clamped to 127 scalar values is at most 127 * 4 = 508 bytes (padded: 512).
    std::array<std::uint8_t, 512> padded{};
    const std::size_t copy_len = std::min(pw.size(), padded.size());
    if (copy_len > 0) {
        std::memcpy(padded.data(), pw.data(), copy_len);
    }
    const std::size_t padded_len = (copy_len + 15u) & ~std::size_t{15u};
    for (std::size_t off = 0; off + kBlockBytes <= padded_len; off += kBlockBytes) {
        encrypt_block_internal(std::span<std::uint8_t, kBlockBytes>(padded.data() + off, kBlockBytes));
    }
    secure_zero(padded.data(), padded.size());
}

void Rar20Decryptor::round(
    std::size_t i,
    std::uint32_t& a,
    std::uint32_t& b,
    std::uint32_t& c,
    std::uint32_t& d) const noexcept {
    const std::uint32_t k = key_[i & 3u];
    const std::uint32_t t1 = (c + std::rotl(d, 11)) ^ k;
    const std::uint32_t ta = a ^ subst_long(t1);
    const std::uint32_t t2 = (d ^ std::rotl(c, 17)) + k;
    const std::uint32_t tb = b ^ subst_long(t2);
    a = c;
    b = d;
    c = ta;
    d = tb;
}

std::uint32_t Rar20Decryptor::subst_long(std::uint32_t value) const noexcept {
    return static_cast<std::uint32_t>(subst_[value & 0xFFu]) |
           (static_cast<std::uint32_t>(subst_[(value >> 8u) & 0xFFu]) << 8u) |
           (static_cast<std::uint32_t>(subst_[(value >> 16u) & 0xFFu]) << 16u) |
           (static_cast<std::uint32_t>(subst_[(value >> 24u) & 0xFFu]) << 24u);
}

void Rar20Decryptor::update_keys(std::span<const std::uint8_t, kBlockBytes> block) noexcept {
    for (std::size_t off = 0; off < kBlockBytes; off += 4) {
        key_[0] ^= kCrc32Table[block[off + 0]];
        key_[1] ^= kCrc32Table[block[off + 1]];
        key_[2] ^= kCrc32Table[block[off + 2]];
        key_[3] ^= kCrc32Table[block[off + 3]];
    }
}

void Rar20Decryptor::encrypt_block_internal(
    std::span<std::uint8_t, kBlockBytes> block) noexcept {
    std::uint32_t a = read_le32_u8(block.data() + 0) ^ key_[0];
    std::uint32_t b = read_le32_u8(block.data() + 4) ^ key_[1];
    std::uint32_t c = read_le32_u8(block.data() + 8) ^ key_[2];
    std::uint32_t d = read_le32_u8(block.data() + 12) ^ key_[3];

    for (std::size_t i = 0; i < 32; ++i) {
        round(i, a, b, c, d);
    }
    write_block_le(block, c ^ key_[0], d ^ key_[1], a ^ key_[2], b ^ key_[3]);
    update_keys(block);
}

void Rar20Decryptor::decrypt_block(
    std::span<std::uint8_t, kBlockBytes> block_inout) noexcept {
    std::array<std::uint8_t, kBlockBytes> saved{};
    std::memcpy(saved.data(), block_inout.data(), kBlockBytes);

    std::uint32_t a = read_le32_u8(block_inout.data() + 0) ^ key_[0];
    std::uint32_t b = read_le32_u8(block_inout.data() + 4) ^ key_[1];
    std::uint32_t c = read_le32_u8(block_inout.data() + 8) ^ key_[2];
    std::uint32_t d = read_le32_u8(block_inout.data() + 12) ^ key_[3];

    for (std::size_t idx = 32; idx > 0; --idx) {
        round(idx - 1, a, b, c, d);
    }
    write_block_le(block_inout, c ^ key_[0], d ^ key_[1], a ^ key_[2], b ^ key_[3]);
    update_keys(saved);
    secure_zero(saved.data(), saved.size());
}

VoidResult Rar20Decryptor::decrypt_inplace(std::span<std::uint8_t> data) {
    if ((data.size() % kBlockBytes) != 0u) {
        return std::unexpected(make_error(
            ErrorCode::CorruptData,
            "RAR 2.0 cipher input is not a multiple of 16 bytes"));
    }
    for (std::size_t off = 0; off + kBlockBytes <= data.size(); off += kBlockBytes) {
        decrypt_block(std::span<std::uint8_t, kBlockBytes>(data.data() + off, kBlockBytes));
    }
    return {};
}

} // namespace unrarun::detail

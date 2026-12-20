// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar4/unpack29.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <utility>

namespace unrarun::detail::rar4 {
namespace {

constexpr std::size_t kLCount = 299u;
constexpr std::size_t kOCount = 60u;
constexpr std::size_t kLowCount = 17u;
constexpr std::size_t kLenCount = 28u;
constexpr std::size_t kTableCount = kLCount + kOCount + kLowCount + kLenCount;

constexpr std::array<std::uint16_t, kLenCount> kLBase = {
    0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 10u, 12u, 14u, 16u, 20u,
    24u, 28u, 32u, 40u, 48u, 56u, 64u, 80u, 96u, 112u, 128u, 160u, 192u, 224u,
};

constexpr std::array<std::uint8_t, kLenCount> kLBits = {
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u, 1u, 1u, 1u, 2u, 2u,
    2u, 2u, 3u, 3u, 3u, 3u, 4u, 4u, 4u, 4u, 5u, 5u, 5u, 5u,
};

constexpr std::array<std::uint32_t, kOCount> kOBase = {
    0u,       1u,       2u,       3u,       4u,       6u,       8u,       12u,
    16u,      24u,      32u,      48u,      64u,      96u,      128u,     192u,
    256u,     384u,     512u,     768u,     1024u,    1536u,    2048u,    3072u,
    4096u,    6144u,    8192u,    12288u,   16384u,   24576u,   32768u,   49152u,
    65536u,   98304u,   131072u,  196608u,  262144u,  327680u,  393216u,  458752u,
    524288u,  589824u,  655360u,  720896u,  786432u,  851968u,  917504u,  983040u,
    1048576u, 1310720u, 1572864u, 1835008u, 2097152u, 2359296u, 2621440u, 2883584u,
    3145728u, 3407872u, 3670016u, 3932160u,
};

constexpr std::array<std::uint8_t, kOCount> kOBits = {
    0u,  0u,  0u,  0u,  1u,  1u,  2u,  2u,  3u,  3u,  4u,  4u,  5u,  5u,  6u,
    6u,  7u,  7u,  8u,  8u,  9u,  9u,  10u, 10u, 11u, 11u, 12u, 12u, 13u, 13u,
    14u, 14u, 15u, 15u, 16u, 16u, 16u, 16u, 16u, 16u, 16u, 16u, 16u, 16u, 16u,
    16u, 16u, 16u, 18u, 18u, 18u, 18u, 18u, 18u, 18u, 18u, 18u, 18u, 18u, 18u,
};

constexpr std::array<std::uint16_t, 8> kSBase = {0u, 4u, 8u, 16u, 32u, 64u, 128u, 192u};
constexpr std::array<std::uint8_t, 8> kSBits = {2u, 2u, 3u, 4u, 5u, 6u, 6u, 6u};

constexpr std::uint64_t kCancelPollMask = 0xFFFu;

[[nodiscard]] bool is_cancelled(const std::atomic<bool>* cancel_flag) noexcept {
    return cancel_flag != nullptr && cancel_flag->load(std::memory_order_relaxed);
}

[[nodiscard]] Error corrupt(const char* msg) {
    return make_error(ErrorCode::CorruptData, msg);
}

/// MSB-first bit reader over a decoded RarVM filter descriptor record.
struct VmBits {
    std::span<const std::uint8_t> data;
    std::size_t pos = 0u;

    [[nodiscard]] Result<std::uint32_t> bits(std::size_t n) {
        std::uint32_t v = 0u;
        for (std::size_t i = 0u; i < n; ++i) {
            const std::size_t byte_idx = pos >> 3u;
            if (byte_idx >= data.size()) {
                return std::unexpected(corrupt("truncated RAR4 filter record"));
            }
            const std::uint32_t shift = 7u - static_cast<std::uint32_t>(pos & 7u);
            const std::uint32_t bit = (static_cast<std::uint32_t>(data[byte_idx]) >> shift) & 1u;
            v = (v << 1u) | bit;
            ++pos;
        }
        return v;
    }

    [[nodiscard]] Result<std::uint32_t> encoded() {
        auto tag_r = bits(2u);
        if (!tag_r) {
            return std::unexpected(tag_r.error());
        }
        switch (*tag_r) {
        case 0u:
            return bits(4u);
        case 1u: {
            auto hi_r = bits(8u);
            if (!hi_r) {
                return std::unexpected(hi_r.error());
            }
            if (*hi_r >= 16u) {
                return *hi_r;
            }
            auto lo_r = bits(4u);
            if (!lo_r) {
                return std::unexpected(lo_r.error());
            }
            return 0xFFFFFF00u | (*hi_r << 4u) | *lo_r;
        }
        case 2u:
            return bits(16u);
        default: {
            auto hi_r = bits(16u);
            if (!hi_r) {
                return std::unexpected(hi_r.error());
            }
            auto lo_r = bits(16u);
            if (!lo_r) {
                return std::unexpected(lo_r.error());
            }
            return (*hi_r << 16u) | *lo_r;
        }
        }
    }
};

} // namespace

void Unpack29::reset() noexcept {
    levels_.fill(0u);
    old_.fill(0u);
    last_len_ = 0u;
    last_dist_ = 0u;
    low_last_ = 0u;
    low_rep_ = 0u;
    in_block_ = false;
    ppm_ = false;
    ppmd_.clear();
    esc_ = PpmdModel::kDefaultEscapeChar;
    programs_.clear();
    last_prog_ = 0u;
    pending_.clear();
    file_start_ = 0u;
    tmp_.clear();
    last_error_was_ppmd_memory_limit_ = false;
    win_.reset();
}

VoidResult Unpack29::reserve_window(
    bool solid,
    std::uint64_t unpacked_size,
    std::uint64_t max_dictionary_bytes) {
    if (!solid) {
        if (auto r = win_.reserve(unpacked_size, max_dictionary_bytes); !r) {
            return r;
        }
        win_.reset();
        return {};
    }

    const std::uint64_t cur_pos = win_.pos();
    const std::uint64_t needed = (unpacked_size > std::numeric_limits<std::uint64_t>::max() - cur_pos)
        ? static_cast<std::uint64_t>(kMaxWindow)
        : std::min<std::uint64_t>(cur_pos + unpacked_size, static_cast<std::uint64_t>(kMaxWindow));
    std::size_t want = std::bit_ceil(
        std::max<std::size_t>(static_cast<std::size_t>(needed), Rar4Window::kMinWindow));
    want = std::clamp(want, Rar4Window::kMinWindow, kMaxWindow);

    if (max_dictionary_bytes > 0u && want > max_dictionary_bytes) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            "RAR4 dictionary window exceeds configured max_dictionary_bytes"));
    }

    if (win_.size() >= want) {
        return {};
    }

    // Preserve existing solid history when growing the ring window.
    std::vector<std::uint8_t> saved;
    const std::uint64_t keep = std::min<std::uint64_t>(cur_pos, static_cast<std::uint64_t>(win_.size()));
    if (keep > 0u) {
        saved.reserve(static_cast<std::size_t>(keep));
        win_.gather(cur_pos - keep, cur_pos, saved);
    }

    if (auto r = win_.reserve(static_cast<std::uint64_t>(want), max_dictionary_bytes); !r) {
        return r;
    }
    win_.reset();
    for (std::uint8_t b : saved) {
        win_.put(b);
    }
    win_.set_written(win_.pos());
    return {};
}

VoidResult Unpack29::decode(
    Rar4ByteSource& src,
    std::uint64_t unpacked_size,
    bool solid,
    const DecodeLimits& limits,
    const std::atomic<bool>* cancel_flag,
    const std::function<VoidResult(std::span<const std::uint8_t>)>& emit) {
    last_error_was_ppmd_memory_limit_ = false;
    if (is_cancelled(cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "RAR4 decode cancelled"));
    }

    if (!solid) {
        reset();
    } else {
        pending_.clear();
    }

    if (auto r = reserve_window(solid, unpacked_size, limits.max_dictionary_bytes); !r) {
        return r;
    }

    if (unpacked_size > std::numeric_limits<std::uint64_t>::max() - win_.pos()) {
        return std::unexpected(corrupt("RAR4 unpacked size overflow"));
    }

    Rar4BitInput inp(inbuf_, src);
    file_start_ = win_.pos();
    const std::uint64_t limit = win_.pos() + unpacked_size;
    const std::uint64_t slice = std::min<std::uint64_t>(
        static_cast<std::uint64_t>(win_.size() / 4u),
        std::uint64_t{1} << 20u);
    std::uint64_t steps = 0u;

    while (win_.pos() < limit) {
        if (is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "RAR4 decode cancelled"));
        }
        if (!in_block_) {
            if (auto r = read_tables(inp, limits); !r) {
                return r;
            }
            in_block_ = true;
        }
        const std::uint64_t end = std::min<std::uint64_t>(limit, win_.pos() + slice);
        const std::uint64_t top = std::min<std::uint64_t>(
            (end > std::numeric_limits<std::uint64_t>::max() - 300u) ? limit : (end + 300u),
            limit);
        if (top > win_.size() && (top - win_.written()) > win_.size()) {
            return std::unexpected(corrupt("RAR4 filtered block too large for window"));
        }

        if (ppm_) {
            if (auto r = run_ppmd(inp, end, limit, limits, cancel_flag, steps); !r) {
                return r;
            }
        } else {
            if (auto r = run_lz(inp, end, limit, limits, cancel_flag, steps); !r) {
                return r;
            }
        }

        if (inp.overrun()) {
            return std::unexpected(corrupt("RAR4 packed data ends early"));
        }
        if (auto r = flush(limit, emit); !r) {
            return r;
        }
    }

    if (unpacked_size > 0u) {
        finish(inp);
    }

    if (auto r = flush(limit, emit); !r) {
        return r;
    }
    if (!pending_.empty() || win_.written() != win_.pos()) {
        return std::unexpected(corrupt("RAR4 filter extends past end of data"));
    }
    return {};
}

void Unpack29::finish(Rar4BitInput& inp) noexcept {
    if (!in_block_) {
        return;
    }
    auto need_r = inp.need();
    if (!need_r) {
        in_block_ = false;
        return;
    }
    if (ppm_) {
        auto c_r = ppmd_.decode_byte(inp);
        if (!c_r) {
            in_block_ = false;
            return;
        }
        if (*c_r == esc_) {
            auto n_r = ppmd_.decode_byte(inp);
            if (!n_r) {
                in_block_ = false;
                return;
            }
            if (*n_r == 0u || *n_r == 2u) {
                in_block_ = false;
            }
        }
    } else {
        const std::uint32_t sym = main_.decode(inp);
        if (sym == 256u) {
            if (inp.bit()) {
                in_block_ = false;
            } else {
                in_block_ = !inp.bit();
            }
        } else if (sym == Rar4Huff::kInvalid) {
            in_block_ = false;
        }
    }
}

VoidResult Unpack29::read_tables(Rar4BitInput& inp, const DecodeLimits& limits) {
    if (auto r = inp.need(); !r) {
        return r;
    }
    inp.align();

    if ((inp.peek32() >> 31u) != 0u) {
        ppm_ = true;
        auto esc_r = ppmd_.init(inp, limits.max_ppmd_memory_bytes);
        if (!esc_r) {
            last_error_was_ppmd_memory_limit_ =
                esc_r.error().code == ErrorCode::LimitExceeded && ppmd_.memory_limit_exceeded();
            return std::unexpected(esc_r.error());
        }
        esc_ = *esc_r;
        return {};
    }

    ppm_ = false;
    inp.skip(1u);
    const bool keep = inp.bit();
    low_last_ = 0u;
    low_rep_ = 0u;

    std::array<std::uint8_t, kTableCount> base_levels{};
    if (keep) {
        base_levels = levels_;
    }

    std::array<std::uint8_t, 20> ll{};
    std::size_t i = 0u;
    while (i < ll.size()) {
        if (auto r = inp.need(); !r) {
            return r;
        }
        const auto v = static_cast<std::uint8_t>(inp.bits(4u));
        if (v == 15u) {
            const auto z = static_cast<std::size_t>(inp.bits(4u));
            if (z == 0u) {
                ll[i++] = 15u;
            } else {
                i = std::min<std::size_t>(i + z + 2u, ll.size());
            }
        } else {
            ll[i++] = v;
        }
    }

    auto lh_r = Rar4Huff::build(ll);
    if (!lh_r) {
        return std::unexpected(lh_r.error());
    }
    const Rar4Huff lh = std::move(*lh_r);

    std::array<std::uint8_t, kTableCount> new_levels{};
    std::size_t p = 0u;
    while (p < kTableCount) {
        if (auto r = inp.need(); !r) {
            return r;
        }
        const std::uint32_t sym = lh.decode(inp);
        if (sym <= 15u) {
            new_levels[p] = static_cast<std::uint8_t>((base_levels[p] + sym) & 15u);
            ++p;
        } else if (sym == 16u || sym == 17u) {
            if (p == 0u) {
                return std::unexpected(corrupt("RAR4 table repeat at start"));
            }
            const std::size_t n = (sym == 16u)
                ? (3u + static_cast<std::size_t>(inp.bits(3u)))
                : (11u + static_cast<std::size_t>(inp.bits(7u)));
            const std::uint8_t v = new_levels[p - 1u];
            const std::size_t e = std::min<std::size_t>(p + n, kTableCount);
            std::fill(new_levels.begin() + static_cast<std::ptrdiff_t>(p),
                      new_levels.begin() + static_cast<std::ptrdiff_t>(e),
                      v);
            p = e;
        } else if (sym == 18u || sym == 19u) {
            const std::size_t n = (sym == 18u)
                ? (3u + static_cast<std::size_t>(inp.bits(3u)))
                : (11u + static_cast<std::size_t>(inp.bits(7u)));
            const std::size_t e = std::min<std::size_t>(p + n, kTableCount);
            std::fill(new_levels.begin() + static_cast<std::ptrdiff_t>(p),
                      new_levels.begin() + static_cast<std::ptrdiff_t>(e),
                      std::uint8_t{0});
            p = e;
        } else {
            return std::unexpected(corrupt("invalid RAR4 code length symbol"));
        }
    }

    if (inp.overrun()) {
        return std::unexpected(corrupt("RAR4 packed data ends early"));
    }

    const std::span<const std::uint8_t> sp(new_levels);
    auto main_r = Rar4Huff::build(sp.subspan(0u, kLCount));
    if (!main_r) {
        return std::unexpected(main_r.error());
    }
    auto offs_r = Rar4Huff::build(sp.subspan(kLCount, kOCount));
    if (!offs_r) {
        return std::unexpected(offs_r.error());
    }
    auto lows_r = Rar4Huff::build(sp.subspan(kLCount + kOCount, kLowCount));
    if (!lows_r) {
        return std::unexpected(lows_r.error());
    }
    auto lens_r = Rar4Huff::build(sp.subspan(kLCount + kOCount + kLowCount, kLenCount));
    if (!lens_r) {
        return std::unexpected(lens_r.error());
    }

    levels_ = new_levels;
    main_ = std::move(*main_r);
    offs_ = std::move(*offs_r);
    lows_ = std::move(*lows_r);
    lens_ = std::move(*lens_r);
    return {};
}

Result<std::size_t> Unpack29::read_len(Rar4BitInput& inp, std::size_t base) const {
    const std::uint32_t slot = lens_.decode(inp);
    if (slot >= kLenCount) {
        return std::unexpected(corrupt("invalid RAR4 length code"));
    }
    std::size_t len = static_cast<std::size_t>(kLBase[slot]) + base;
    const std::uint32_t eb = kLBits[slot];
    if (eb != 0u) {
        len += static_cast<std::size_t>(inp.bits(eb));
    }
    return len;
}

Result<std::size_t> Unpack29::read_offset(Rar4BitInput& inp) {
    const std::uint32_t slot = offs_.decode(inp);
    if (slot >= kOCount) {
        return std::unexpected(corrupt("invalid RAR4 offset code"));
    }
    std::size_t off = static_cast<std::size_t>(kOBase[slot]) + 1u;
    const std::uint32_t eb = kOBits[slot];
    if (eb != 0u) {
        if (slot > 9u) {
            if (eb > 4u) {
                off += static_cast<std::size_t>(inp.bits(eb - 4u)) << 4u;
            }
            if (low_rep_ > 0u) {
                --low_rep_;
                off += low_last_;
            } else {
                const std::uint32_t low = lows_.decode(inp);
                if (low == 16u) {
                    low_rep_ = 15u;
                    off += low_last_;
                } else if (low < 16u) {
                    low_last_ = static_cast<std::size_t>(low);
                    off += low_last_;
                } else {
                    return std::unexpected(corrupt("invalid RAR4 low offset code"));
                }
            }
        } else {
            off += static_cast<std::size_t>(inp.bits(eb));
        }
    }
    return off;
}

void Unpack29::push_old(std::size_t dist) noexcept {
    old_[3] = old_[2];
    old_[2] = old_[1];
    old_[1] = old_[0];
    old_[0] = dist;
}

VoidResult Unpack29::end_of_block(Rar4BitInput& inp) {
    if (inp.bit()) {
        in_block_ = false;
        return {};
    }
    (void)inp.bit();
    return std::unexpected(corrupt("RAR4 member ends before its declared size"));
}

VoidResult Unpack29::run_lz(
    Rar4BitInput& inp,
    std::uint64_t end,
    std::uint64_t limit,
    const DecodeLimits& limits,
    const std::atomic<bool>* cancel_flag,
    std::uint64_t& steps) {
    while (win_.pos() < end) {
        if ((++steps & kCancelPollMask) == 0u && is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "RAR4 decode cancelled"));
        }
        if (auto r = inp.need(); !r) {
            return r;
        }

        const std::uint32_t sym = main_.decode(inp);
        if (sym < 256u) {
            win_.put(static_cast<std::uint8_t>(sym));
            continue;
        }

        std::size_t len = 0u;
        std::size_t dist = 0u;
        if (sym == 256u) {
            return end_of_block(inp);
        }
        if (sym == 257u) {
            if (auto r = read_vm_lz(inp, limits); !r) {
                return r;
            }
            continue;
        }
        if (sym == 258u) {
            if (last_len_ == 0u) {
                continue;
            }
            len = last_len_;
            dist = last_dist_;
        } else if (sym >= 259u && sym <= 262u) {
            const std::size_t idx = static_cast<std::size_t>(sym - 259u);
            dist = old_[idx];
            auto len_r = read_len(inp, 2u);
            if (!len_r) {
                return std::unexpected(len_r.error());
            }
            len = *len_r;
            for (std::size_t i = idx; i > 0u; --i) {
                old_[i] = old_[i - 1u];
            }
            old_[0] = dist;
            last_dist_ = dist;
            last_len_ = len;
        } else if (sym >= 263u && sym <= 270u) {
            const std::size_t idx = static_cast<std::size_t>(sym - 263u);
            dist = static_cast<std::size_t>(kSBase[idx]) + 1u +
                   static_cast<std::size_t>(inp.bits(kSBits[idx]));
            len = 2u;
            push_old(dist);
            last_dist_ = dist;
            last_len_ = len;
        } else if (sym >= 271u && sym <= 298u) {
            const std::size_t slot = static_cast<std::size_t>(sym - 271u);
            len = static_cast<std::size_t>(kLBase[slot]) + 3u;
            const std::uint32_t eb = kLBits[slot];
            if (eb != 0u) {
                len += static_cast<std::size_t>(inp.bits(eb));
            }
            auto dist_r = read_offset(inp);
            if (!dist_r) {
                return std::unexpected(dist_r.error());
            }
            dist = *dist_r;
            if (dist >= 0x2000u) {
                ++len;
            }
            if (dist >= 0x40000u) {
                ++len;
            }
            push_old(dist);
            last_dist_ = dist;
            last_len_ = len;
        } else {
            return std::unexpected(corrupt("invalid RAR4 LZ symbol"));
        }

        if (static_cast<std::uint64_t>(len) > (limit - win_.pos()) || !win_.copy(dist, len)) {
            return std::unexpected(corrupt("invalid RAR4 LZ match"));
        }
    }
    return {};
}

VoidResult Unpack29::run_ppmd(
    Rar4BitInput& inp,
    std::uint64_t end,
    std::uint64_t limit,
    const DecodeLimits& limits,
    const std::atomic<bool>* cancel_flag,
    std::uint64_t& steps) {
    while (win_.pos() < end) {
        if ((++steps & kCancelPollMask) == 0u && is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "RAR4 decode cancelled"));
        }
        auto c_r = ppmd_.decode_byte(inp);
        if (!c_r) {
            return std::unexpected(c_r.error());
        }
        const std::uint8_t c = *c_r;
        if (c != esc_) {
            win_.put(c);
            continue;
        }
        auto n_r = ppmd_.decode_byte(inp);
        if (!n_r) {
            return std::unexpected(n_r.error());
        }
        switch (*n_r) {
        case 0u:
            in_block_ = false;
            return {};
        case 1u:
            win_.put(esc_);
            break;
        case 2u:
            return std::unexpected(corrupt("RAR4 member ends before its declared size"));
        case 3u:
            if (auto r = read_vm_ppmd(inp, limits); !r) {
                return r;
            }
            break;
        case 4u: {
            std::size_t off = 0u;
            for (int i = 0; i < 3; ++i) {
                auto b_r = ppmd_.decode_byte(inp);
                if (!b_r) {
                    return std::unexpected(b_r.error());
                }
                off = (off << 8u) | static_cast<std::size_t>(*b_r);
            }
            auto len_r = ppmd_.decode_byte(inp);
            if (!len_r) {
                return std::unexpected(len_r.error());
            }
            const std::size_t len = static_cast<std::size_t>(*len_r) + 32u;
            if (static_cast<std::uint64_t>(len) > (limit - win_.pos()) || !win_.copy(off + 2u, len)) {
                return std::unexpected(corrupt("invalid RAR4 PPMd match"));
            }
            break;
        }
        case 5u: {
            auto len_r = ppmd_.decode_byte(inp);
            if (!len_r) {
                return std::unexpected(len_r.error());
            }
            const std::size_t len = static_cast<std::size_t>(*len_r) + 4u;
            if (static_cast<std::uint64_t>(len) > (limit - win_.pos()) || !win_.copy(1u, len)) {
                return std::unexpected(corrupt("invalid RAR4 PPMd RLE match"));
            }
            break;
        }
        default:
            return std::unexpected(corrupt("invalid RAR4 PPMd escape command"));
        }
    }
    return {};
}

VoidResult Unpack29::read_vm_lz(Rar4BitInput& inp, const DecodeLimits& limits) {
    if (auto r = inp.need(); !r) {
        return r;
    }
    const auto first = static_cast<std::uint8_t>(inp.bits(8u));
    std::size_t len = static_cast<std::size_t>(first & 7u) + 1u;
    if (len == 7u) {
        len = static_cast<std::size_t>(inp.bits(8u)) + 7u;
    } else if (len == 8u) {
        len = static_cast<std::size_t>(inp.bits(16u));
    }

    std::vector<std::uint8_t> data;
    data.reserve(len);
    for (std::size_t i = 0u; i < len; ++i) {
        if (auto r = inp.need(); !r) {
            return r;
        }
        data.push_back(static_cast<std::uint8_t>(inp.bits(8u)));
    }
    if (inp.overrun()) {
        return std::unexpected(corrupt("RAR4 packed data ends early in filter record"));
    }
    return parse_vm(first, data, limits);
}

VoidResult Unpack29::read_vm_ppmd(Rar4BitInput& inp, const DecodeLimits& limits) {
    auto first_r = ppmd_.decode_byte(inp);
    if (!first_r) {
        return std::unexpected(first_r.error());
    }
    const std::uint8_t first = *first_r;
    std::size_t len = static_cast<std::size_t>(first & 7u) + 1u;
    if (len == 7u) {
        auto b_r = ppmd_.decode_byte(inp);
        if (!b_r) {
            return std::unexpected(b_r.error());
        }
        len = static_cast<std::size_t>(*b_r) + 7u;
    } else if (len == 8u) {
        auto hi_r = ppmd_.decode_byte(inp);
        if (!hi_r) {
            return std::unexpected(hi_r.error());
        }
        auto lo_r = ppmd_.decode_byte(inp);
        if (!lo_r) {
            return std::unexpected(lo_r.error());
        }
        len = (static_cast<std::size_t>(*hi_r) << 8u) | static_cast<std::size_t>(*lo_r);
    }

    std::vector<std::uint8_t> data;
    data.reserve(len);
    for (std::size_t i = 0u; i < len; ++i) {
        auto b_r = ppmd_.decode_byte(inp);
        if (!b_r) {
            return std::unexpected(b_r.error());
        }
        data.push_back(*b_r);
    }
    return parse_vm(first, data, limits);
}

VoidResult Unpack29::parse_vm(
    std::uint8_t first,
    std::span<const std::uint8_t> data,
    const DecodeLimits& limits) {
    VmBits b{data, 0u};

    std::size_t idx = 0u;
    if ((first & 0x80u) != 0u) {
        auto v_r = b.encoded();
        if (!v_r) {
            return std::unexpected(v_r.error());
        }
        if (*v_r == 0u) {
            programs_.clear();
            pending_.clear();
            idx = 0u;
        } else {
            idx = static_cast<std::size_t>(*v_r - 1u);
        }
    } else {
        idx = last_prog_;
    }

    if (idx > programs_.size()) {
        return std::unexpected(corrupt("invalid RAR4 filter program index"));
    }
    last_prog_ = idx;
    const bool is_new = (idx == programs_.size());

    auto start_r = b.encoded();
    if (!start_r) {
        return std::unexpected(start_r.error());
    }
    std::uint64_t rel_start = static_cast<std::uint64_t>(*start_r);
    if ((first & 0x40u) != 0u) {
        rel_start += 258u;
    }
    if (rel_start > std::numeric_limits<std::uint64_t>::max() - win_.pos()) {
        return std::unexpected(corrupt("RAR4 filter start offset overflow"));
    }
    const std::uint64_t start = win_.pos() + rel_start;

    std::uint32_t size = is_new ? 0u : programs_[idx].block_size;
    if ((first & 0x20u) != 0u) {
        auto sz_r = b.encoded();
        if (!sz_r) {
            return std::unexpected(sz_r.error());
        }
        size = *sz_r;
    }
    if (size > kFormatMaxFilterBlockBytes) {
        return std::unexpected(corrupt("RAR4 filter block size exceeds format limit"));
    }
    if (limits.max_filter_block_bytes > 0u && size > limits.max_filter_block_bytes) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            "RAR4 filter block size exceeds configured max_filter_block_bytes"));
    }

    std::array<std::uint32_t, 7> regs{};
    regs[3] = 0x3C000u;
    regs[4] = size;
    if (!is_new) {
        regs[5] = programs_[idx].exec_count;
    }

    if ((first & 0x10u) != 0u) {
        auto mask_r = b.bits(7u);
        if (!mask_r) {
            return std::unexpected(mask_r.error());
        }
        const std::uint32_t mask = *mask_r;
        for (std::size_t i = 0u; i < regs.size(); ++i) {
            if ((mask & (1u << static_cast<std::uint32_t>(i))) != 0u) {
                auto val_r = b.encoded();
                if (!val_r) {
                    return std::unexpected(val_r.error());
                }
                regs[i] = *val_r;
            }
        }
    }

    if (is_new) {
        if (programs_.size() >= kMaxPrograms) {
            return std::unexpected(corrupt("too many RAR4 filter programs"));
        }
        auto n_r = b.encoded();
        if (!n_r) {
            return std::unexpected(n_r.error());
        }
        const std::uint32_t n = *n_r;
        if (n == 0u || n >= 0x10000u) {
            return std::unexpected(corrupt("invalid RAR4 filter code size"));
        }
        std::vector<std::uint8_t> code;
        code.reserve(static_cast<std::size_t>(n));
        for (std::uint32_t i = 0u; i < n; ++i) {
            auto byte_r = b.bits(8u);
            if (!byte_r) {
                return std::unexpected(byte_r.error());
            }
            code.push_back(static_cast<std::uint8_t>(*byte_r));
        }
        const auto kind = identify_rar4_standard_filter(code);
        if (!kind) {
            if (!validate_rar4_filter_xor(code)) {
                return std::unexpected(corrupt("invalid RAR4 filter bytecode checksum"));
            }
            return std::unexpected(make_error(
                ErrorCode::UnsupportedFeature,
                "custom RarVM bytecode filters are intentionally unsupported"));
        }
        programs_.push_back(Program{*kind, size, 0u});
    } else {
        Program& p = programs_[idx];
        p.exec_count = static_cast<std::uint32_t>(p.exec_count + 1u);
        p.block_size = size;
    }

    if ((first & 0x08u) != 0u) {
        auto gn_r = b.encoded();
        if (!gn_r) {
            return std::unexpected(gn_r.error());
        }
        if (*gn_r > 0x2000u - 64u) {
            return std::unexpected(corrupt("RAR4 filter global data exceeds limit"));
        }
    }

    if (limits.max_queued_filters > 0u && pending_.size() >= limits.max_queued_filters) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            "RAR4 queued filter count exceeds configured max_queued_filters"));
    }

    pending_.push_back(PendingFilter{idx, start, size, regs});
    return {};
}

VoidResult Unpack29::flush(
    std::uint64_t limit,
    const std::function<VoidResult(std::span<const std::uint8_t>)>& emit) {
    for (;;) {
        if (pending_.empty()) {
            const std::uint64_t from = win_.written();
            const std::uint64_t to = win_.pos();
            if (from < to) {
                if (auto r = win_.emit(from, to, emit); !r) {
                    return r;
                }
                win_.set_written(to);
            }
            return {};
        }

        const PendingFilter first = pending_.front();
        if (first.start < win_.written()) {
            return std::unexpected(corrupt("overlapping RAR4 filters"));
        }
        if (first.start > win_.written()) {
            const std::uint64_t to = std::min<std::uint64_t>(first.start, win_.pos());
            if (auto r = win_.emit(win_.written(), to, emit); !r) {
                return r;
            }
            win_.set_written(to);
            if (to < first.start) {
                return {};
            }
        }

        if (static_cast<std::uint64_t>(first.size) > limit ||
            first.start > (limit - static_cast<std::uint64_t>(first.size))) {
            return std::unexpected(corrupt("RAR4 filter extends past end of data"));
        }
        const std::uint64_t end = first.start + static_cast<std::uint64_t>(first.size);
        if (end > win_.pos()) {
            return {};
        }

        tmp_.clear();
        win_.gather(first.start, end, tmp_);
        const auto file_offset = static_cast<std::uint32_t>(first.start - file_start_);

        PendingFilter cur = first;
        for (;;) {
            if (cur.prog >= programs_.size()) {
                return std::unexpected(corrupt("invalid RAR4 filter program reference"));
            }
            if (auto r = apply_rar4_standard_filter(
                    programs_[cur.prog].kind, tmp_, file_offset, cur.regs);
                !r) {
                return r;
            }
            pending_.erase(pending_.begin());
            if (!pending_.empty() &&
                pending_.front().start == first.start &&
                static_cast<std::size_t>(pending_.front().size) == tmp_.size()) {
                cur = pending_.front();
            } else {
                break;
            }
        }

        if (auto r = emit(std::span<const std::uint8_t>(tmp_.data(), tmp_.size())); !r) {
            return r;
        }
        win_.set_written(end);
    }
}

} // namespace unrarun::detail::rar4

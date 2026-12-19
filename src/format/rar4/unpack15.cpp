// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar4/unpack15.hpp"

#include <algorithm>
#include <limits>

namespace unrarun::detail::rar4 {
namespace {

constexpr std::uint64_t kCancelPollMask = 0xFFFu;

constexpr std::array<std::uint16_t, 11> kDecL1 = {
    0x8000, 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF200, 0xFFFF,
};
constexpr std::array<std::uint16_t, 13> kPosL1 = {
    0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32,
};

constexpr std::array<std::uint16_t, 10> kDecL2 = {
    0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF240, 0xFFFF,
};
constexpr std::array<std::uint16_t, 13> kPosL2 = {
    0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36,
};

constexpr std::array<std::uint16_t, 9> kDecHf0 = {
    0x8000, 0xC000, 0xE000, 0xF200, 0xF200, 0xF200, 0xF200, 0xF200, 0xFFFF,
};
constexpr std::array<std::uint16_t, 13> kPosHf0 = {
    0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33,
};

constexpr std::array<std::uint16_t, 8> kDecHf1 = {
    0x2000, 0xC000, 0xE000, 0xF000, 0xF200, 0xF200, 0xF7E0, 0xFFFF,
};
constexpr std::array<std::uint16_t, 13> kPosHf1 = {
    0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127,
};

constexpr std::array<std::uint16_t, 8> kDecHf2 = {
    0x1000, 0x2400, 0x8000, 0xC000, 0xFA00, 0xFFFF, 0xFFFF, 0xFFFF,
};
constexpr std::array<std::uint16_t, 13> kPosHf2 = {
    0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0,
};

constexpr std::array<std::uint16_t, 7> kDecHf3 = {
    0x0800, 0x2400, 0xEE00, 0xFE80, 0xFFFF, 0xFFFF, 0xFFFF,
};
constexpr std::array<std::uint16_t, 13> kPosHf3 = {
    0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0,
};

constexpr std::array<std::uint16_t, 6> kDecHf4 = {
    0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF,
};
constexpr std::array<std::uint16_t, 13> kPosHf4 = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0,
};

constexpr std::array<std::uint8_t, 16> kShortLen1 = {
    1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0,
};
constexpr std::array<std::uint8_t, 15> kShortXor1 = {
    0x00, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE, 0xFF, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0,
};

constexpr std::array<std::uint8_t, 16> kShortLen2 = {
    2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0,
};
constexpr std::array<std::uint8_t, 15> kShortXor2 = {
    0x00, 0x40, 0x60, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0,
};

[[nodiscard]] bool is_cancelled(const std::atomic<bool>* cancel_flag) noexcept {
    return cancel_flag != nullptr && cancel_flag->load(std::memory_order_relaxed);
}

[[nodiscard]] std::uint32_t bits16(const Rar4BitInput& inp) noexcept {
    return inp.peek32() >> 16u;
}

template <std::size_t DecN>
[[nodiscard]] std::uint32_t decode_num(
    Rar4BitInput& inp,
    std::uint32_t num,
    std::uint32_t start,
    const std::array<std::uint16_t, DecN>& dec,
    const std::array<std::uint16_t, 13>& pos) noexcept {
    const std::uint32_t masked = num & 0xFFF0u;
    std::size_t i = 0u;
    while (i + 1u < DecN && static_cast<std::uint32_t>(dec[i]) <= masked && start < 12u) {
        ++start;
        ++i;
    }
    inp.skip(start);
    const std::uint32_t prev = (i > 0u) ? static_cast<std::uint32_t>(dec[i - 1u]) : 0u;
    const std::uint32_t shift = (start < 16u) ? (16u - start) : 0u;
    const std::uint32_t base = (masked >= prev) ? ((masked - prev) >> shift) : 0u;
    return base + static_cast<std::uint32_t>(pos[start]);
}

void corr_huff(std::array<std::uint16_t, 256>& set, std::array<std::uint8_t, 256>& to_place) noexcept {
    std::size_t pos = 0u;
    for (std::uint16_t r = 8u; r-- > 0u;) {
        for (std::size_t j = 0; j < 32u; ++j) {
            set[pos] = static_cast<std::uint16_t>((set[pos] & 0xFF00u) | r);
            ++pos;
        }
    }
    to_place.fill(0u);
    for (std::size_t r = 7u; r-- > 0u;) {
        to_place[r] = static_cast<std::uint8_t>((7u - r) * 32u);
    }
}

} // namespace

Unpack15::Unpack15() noexcept {
    reset();
}

void Unpack15::reset() noexcept {
    avr_plc_b_ = 0u;
    avr_ln1_ = 0u;
    avr_ln2_ = 0u;
    avr_ln3_ = 0u;
    num_huf_ = 0u;
    buf60_ = 0u;
    avr_plc_ = 0x3500u;
    max_dist3_ = 0x2001u;
    nhfb_ = 0x80u;
    nlzb_ = 0x80u;
    old_dist_.fill(std::numeric_limits<std::uint32_t>::max());
    old_ptr_ = 0u;
    last_dist_ = std::numeric_limits<std::uint32_t>::max();
    last_len_ = 0u;
    for (std::size_t i = 0; i < 256u; ++i) {
        ch_set_[i] = static_cast<std::uint16_t>(i << 8u);
        ch_set_b_[i] = static_cast<std::uint16_t>(i << 8u);
        ch_set_a_[i] = static_cast<std::uint16_t>(i);
        const auto neg = static_cast<std::uint8_t>(0u - static_cast<std::uint8_t>(i));
        ch_set_c_[i] = static_cast<std::uint16_t>(static_cast<std::uint16_t>(neg) << 8u);
    }
    n_to_pl_.fill(0u);
    n_to_pl_b_.fill(0u);
    n_to_pl_c_.fill(0u);
    corr_huff(ch_set_b_, n_to_pl_b_);
}

VoidResult Unpack15::decode(
    Rar4ByteSource& src,
    std::uint64_t unpacked_size,
    bool solid,
    const DecodeLimits& limits,
    const std::atomic<bool>* cancel_flag,
    const std::function<VoidResult(std::span<const std::uint8_t>)>& emit) {
    if (is_cancelled(cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "RAR15 decode cancelled"));
    }

    flags_cnt_ = -2;
    flag_buf_ = 0u;
    st_mode_ = false;
    l_count_ = 0u;

    if (!solid) {
        reset();
        win_.reset();
    }

    const std::uint64_t want = solid
        ? static_cast<std::uint64_t>(kMaxWindow)
        : std::min<std::uint64_t>(unpacked_size, static_cast<std::uint64_t>(kMaxWindow));
    if (auto r = win_.reserve(want, limits.max_dictionary_bytes); !r) {
        return r;
    }

    if (unpacked_size == 0u) {
        return {};
    }

    if (win_.pos() > std::numeric_limits<std::uint64_t>::max() - unpacked_size) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR15 unpacked size overflow"));
    }

    Rar4BitInput inp(inbuf_, src);
    const std::uint64_t limit = win_.pos() + unpacked_size;
    limit_ = limit;
    const std::uint64_t slice = std::max<std::uint64_t>(
        1u,
        std::min<std::uint64_t>(static_cast<std::uint64_t>(win_.size()) / 4u, std::uint64_t{1} << 20));
    std::uint64_t steps = 0u;

    while (win_.pos() < limit) {
        const std::uint64_t end = std::min<std::uint64_t>(limit, win_.pos() + slice);
        while (win_.pos() < end) {
            if ((steps++ & kCancelPollMask) == 0u && is_cancelled(cancel_flag)) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "RAR15 decode cancelled"));
            }
            if (auto r = inp.need(); !r) {
                return r;
            }
            if (auto r = step(inp); !r) {
                return r;
            }
        }
        if (inp.overrun()) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR15 packed data ends early"));
        }
        if (auto r = win_.emit(win_.written(), win_.pos(), emit); !r) {
            return r;
        }
        win_.set_written(win_.pos());
    }
    return {};
}

VoidResult Unpack15::step(Rar4BitInput& inp) {
    if (flags_cnt_ == -2) {
        get_flags(inp);
        flags_cnt_ = 8;
    }
    if (st_mode_) {
        return huff_decode(inp);
    }
    --flags_cnt_;
    if (flags_cnt_ < 0) {
        get_flags(inp);
        flags_cnt_ = 7;
    }
    if ((flag_buf_ & 0x80u) != 0u) {
        flag_buf_ = (flag_buf_ << 1u) & 0xFFu;
        return (nlzb_ > nhfb_) ? long_lz(inp) : huff_decode(inp);
    }
    flag_buf_ = (flag_buf_ << 1u) & 0xFFu;
    --flags_cnt_;
    if (flags_cnt_ < 0) {
        get_flags(inp);
        flags_cnt_ = 7;
    }
    if ((flag_buf_ & 0x80u) != 0u) {
        flag_buf_ = (flag_buf_ << 1u) & 0xFFu;
        return (nlzb_ > nhfb_) ? huff_decode(inp) : long_lz(inp);
    }
    flag_buf_ = (flag_buf_ << 1u) & 0xFFu;
    return short_lz(inp);
}

std::uint32_t Unpack15::short_len1(std::size_t pos) const noexcept {
    return (pos == 1u) ? (buf60_ + 3u) : static_cast<std::uint32_t>(kShortLen1[pos]);
}

std::uint32_t Unpack15::short_len2(std::size_t pos) const noexcept {
    return (pos == 3u) ? (buf60_ + 3u) : static_cast<std::uint32_t>(kShortLen2[pos]);
}

VoidResult Unpack15::short_lz(Rar4BitInput& inp) {
    num_huf_ = 0u;
    std::uint32_t field = bits16(inp);
    if (l_count_ == 2u) {
        inp.skip(1u);
        if (field >= 0x8000u) {
            return copy_match(last_dist_, last_len_);
        }
        field = (field << 1u) & 0xFFFFu;
        l_count_ = 0u;
    }
    const auto bb = static_cast<std::uint8_t>((field >> 8u) & 0xFFu);
    std::size_t length = 0u;
    if (avr_ln1_ < 37u) {
        for (;;) {
            const std::uint32_t sl = short_len1(length);
            const auto mask = static_cast<std::uint8_t>(~(0xFFu >> sl));
            if (((bb ^ kShortXor1[length]) & mask) == 0u) {
                break;
            }
            ++length;
            if (length >= 15u) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR15 invalid short code"));
            }
        }
        inp.skip(short_len1(length));
    } else {
        for (;;) {
            const std::uint32_t sl = short_len2(length);
            const auto mask = static_cast<std::uint8_t>(~(0xFFu >> sl));
            if (((bb ^ kShortXor2[length]) & mask) == 0u) {
                break;
            }
            ++length;
            if (length >= 15u) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR15 invalid short code"));
            }
        }
        inp.skip(short_len2(length));
    }

    auto len = static_cast<std::uint32_t>(length);
    if (len >= 9u) {
        if (len == 9u) {
            ++l_count_;
            return copy_match(last_dist_, last_len_);
        }
        if (len == 14u) {
            l_count_ = 0u;
            len = decode_num(inp, bits16(inp), 3u, kDecL2, kPosL2) + 5u;
            const std::uint32_t dist = (bits16(inp) >> 1u) | 0x8000u;
            inp.skip(15u);
            last_len_ = len;
            last_dist_ = dist;
            return copy_match(dist, len);
        }
        l_count_ = 0u;
        const std::uint32_t save = len;
        const std::size_t idx = (old_ptr_ - static_cast<std::size_t>(len - 9u)) & 3u;
        const std::uint32_t dist = old_dist_[idx];
        len = decode_num(inp, bits16(inp), 2u, kDecL1, kPosL1) + 2u;
        if (len == 0x101u && save == 10u) {
            buf60_ ^= 1u;
            return {};
        }
        if (dist > 256u) {
            ++len;
        }
        if (dist >= max_dist3_) {
            ++len;
        }
        remember(dist, len);
        return copy_match(dist, len);
    }

    l_count_ = 0u;
    avr_ln1_ += len;
    avr_ln1_ -= avr_ln1_ >> 4u;
    const auto place = static_cast<std::size_t>(decode_num(inp, bits16(inp), 5u, kDecHf2, kPosHf2) & 0xFFu);
    std::uint32_t dist = static_cast<std::uint32_t>(ch_set_a_[place]);
    if (place > 0u) {
        const std::uint16_t last = ch_set_a_[place - 1u];
        ch_set_a_[place] = last;
        ch_set_a_[place - 1u] = static_cast<std::uint16_t>(dist);
    }
    len += 2u;
    dist += 1u;
    remember(dist, len);
    return copy_match(dist, len);
}

VoidResult Unpack15::long_lz(Rar4BitInput& inp) {
    num_huf_ = 0u;
    nlzb_ += 16u;
    if (nlzb_ > 0xFFu) {
        nlzb_ = 0x90u;
        nhfb_ >>= 1u;
    }
    const std::uint32_t old_avr2 = avr_ln2_;
    std::uint32_t field = bits16(inp);
    std::uint32_t len = 0u;
    if (avr_ln2_ >= 122u) {
        len = decode_num(inp, field, 3u, kDecL2, kPosL2);
    } else if (avr_ln2_ >= 64u) {
        len = decode_num(inp, field, 2u, kDecL1, kPosL1);
    } else if (field < 0x100u) {
        inp.skip(16u);
        len = field;
    } else {
        std::uint32_t l = 0u;
        while (l < 16u && ((field << l) & 0x8000u) == 0u) {
            ++l;
        }
        inp.skip(l + 1u);
        len = l;
    }
    avr_ln2_ += len;
    avr_ln2_ -= avr_ln2_ >> 5u;

    field = bits16(inp);
    std::uint32_t place = 0u;
    if (avr_plc_b_ > 0x28FFu) {
        place = decode_num(inp, field, 5u, kDecHf2, kPosHf2);
    } else if (avr_plc_b_ > 0x06FFu) {
        place = decode_num(inp, field, 5u, kDecHf1, kPosHf1);
    } else {
        place = decode_num(inp, field, 4u, kDecHf0, kPosHf0);
    }
    avr_plc_b_ += place;
    avr_plc_b_ -= avr_plc_b_ >> 8u;

    const auto idx = static_cast<std::size_t>(place & 0xFFu);
    std::uint32_t dist = 0u;
    std::size_t new_place = 0u;
    for (;;) {
        dist = static_cast<std::uint32_t>(ch_set_b_[idx]);
        const auto bucket = static_cast<std::size_t>(dist & 0xFFu);
        const auto np = static_cast<std::size_t>(n_to_pl_b_[bucket]);
        n_to_pl_b_[bucket] = static_cast<std::uint8_t>(n_to_pl_b_[bucket] + 1u);
        ++dist;
        if ((dist & 0xFFu) == 0u) {
            corr_huff(ch_set_b_, n_to_pl_b_);
        } else {
            new_place = np;
            break;
        }
    }
    ch_set_b_[idx] = ch_set_b_[new_place];
    ch_set_b_[new_place] = static_cast<std::uint16_t>(dist);

    dist = ((dist & 0xFF00u) | (bits16(inp) >> 8u)) >> 1u;
    inp.skip(7u);

    const std::uint32_t old_avr3 = avr_ln3_;
    if (len != 1u && len != 4u) {
        if (len == 0u && dist <= max_dist3_) {
            ++avr_ln3_;
            avr_ln3_ -= avr_ln3_ >> 8u;
        } else if (avr_ln3_ > 0u) {
            --avr_ln3_;
        }
    }
    len += 3u;
    if (dist >= max_dist3_) {
        ++len;
    }
    if (dist <= 256u) {
        len += 8u;
    }
    if (old_avr3 > 0xB0u || (avr_plc_ >= 0x2A00u && old_avr2 < 0x40u)) {
        max_dist3_ = 0x7F00u;
    } else {
        max_dist3_ = 0x2001u;
    }
    remember(dist, len);
    return copy_match(dist, len);
}

VoidResult Unpack15::huff_decode(Rar4BitInput& inp) {
    const std::uint32_t field = bits16(inp);
    std::uint32_t place = 0u;
    if (avr_plc_ > 0x75FFu) {
        place = decode_num(inp, field, 8u, kDecHf4, kPosHf4);
    } else if (avr_plc_ > 0x5DFFu) {
        place = decode_num(inp, field, 6u, kDecHf3, kPosHf3);
    } else if (avr_plc_ > 0x35FFu) {
        place = decode_num(inp, field, 5u, kDecHf2, kPosHf2);
    } else if (avr_plc_ > 0x0DFFu) {
        place = decode_num(inp, field, 5u, kDecHf1, kPosHf1);
    } else {
        place = decode_num(inp, field, 4u, kDecHf0, kPosHf0);
    }
    place &= 0xFFu;

    if (st_mode_) {
        if (place == 0u && field > 0x0FFFu) {
            place = 0x100u;
        }
        if (place == 0u) {
            const std::uint32_t f = bits16(inp);
            inp.skip(1u);
            if ((f & 0x8000u) != 0u) {
                num_huf_ = 0u;
                st_mode_ = false;
                return {};
            }
            const std::uint32_t len = ((f & 0x4000u) != 0u) ? 4u : 3u;
            inp.skip(1u);
            std::uint32_t dist = decode_num(inp, bits16(inp), 5u, kDecHf2, kPosHf2);
            dist = (dist << 5u) | (bits16(inp) >> 11u);
            inp.skip(5u);
            return copy_match(dist, len);
        }
        --place;
    } else {
        if (num_huf_ >= 16u && flags_cnt_ == 0) {
            st_mode_ = true;
        }
        ++num_huf_;
    }

    avr_plc_ += place;
    avr_plc_ -= avr_plc_ >> 8u;
    nhfb_ += 16u;
    if (nhfb_ > 0xFFu) {
        nhfb_ = 0x90u;
        nlzb_ >>= 1u;
    }

    const auto idx = static_cast<std::size_t>(place);
    const auto byte = static_cast<std::uint8_t>((ch_set_[idx] >> 8u) & 0xFFu);
    if (auto r = put_byte(byte); !r) {
        return r;
    }

    std::uint32_t cur = 0u;
    std::size_t new_place = 0u;
    for (;;) {
        cur = static_cast<std::uint32_t>(ch_set_[idx]);
        const auto bucket = static_cast<std::size_t>(cur & 0xFFu);
        const auto np = static_cast<std::size_t>(n_to_pl_[bucket]);
        n_to_pl_[bucket] = static_cast<std::uint8_t>(n_to_pl_[bucket] + 1u);
        ++cur;
        if ((cur & 0xFFu) > 0xA1u) {
            corr_huff(ch_set_, n_to_pl_);
        } else {
            new_place = np;
            break;
        }
    }
    ch_set_[idx] = ch_set_[new_place];
    ch_set_[new_place] = static_cast<std::uint16_t>(cur);
    return {};
}

void Unpack15::get_flags(Rar4BitInput& inp) noexcept {
    const auto place = static_cast<std::size_t>(decode_num(inp, bits16(inp), 5u, kDecHf2, kPosHf2));
    if (place >= 256u) {
        return;
    }
    std::uint32_t flags = 0u;
    std::size_t new_place = 0u;
    for (;;) {
        flags = static_cast<std::uint32_t>(ch_set_c_[place]);
        const auto bucket = static_cast<std::size_t>(flags & 0xFFu);
        const auto np = static_cast<std::size_t>(n_to_pl_c_[bucket]);
        n_to_pl_c_[bucket] = static_cast<std::uint8_t>(n_to_pl_c_[bucket] + 1u);
        flag_buf_ = flags >> 8u;
        ++flags;
        if ((flags & 0xFFu) == 0u) {
            corr_huff(ch_set_c_, n_to_pl_c_);
        } else {
            new_place = np;
            break;
        }
    }
    ch_set_c_[place] = ch_set_c_[new_place];
    ch_set_c_[new_place] = static_cast<std::uint16_t>(flags);
}

VoidResult Unpack15::put_byte(std::uint8_t b) {
    if (win_.pos() >= limit_) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR15 data past end of member"));
    }
    win_.put(b);
    return {};
}

VoidResult Unpack15::copy_match(std::uint32_t dist, std::uint32_t len) {
    if (static_cast<std::uint64_t>(len) > limit_ - win_.pos()) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR15 match exceeds unpacked size"));
    }
    const auto d = static_cast<std::size_t>(dist);
    const auto l = static_cast<std::size_t>(len);
    if (d == 0u || d > kMaxWindow || static_cast<std::uint64_t>(d) > win_.pos()) {
        // Reaches outside the window: the initial window held zeros.
        for (std::size_t i = 0; i < l; ++i) {
            win_.put(0u);
        }
        return {};
    }
    if (!win_.copy(d, l)) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR15 match distance out of range"));
    }
    return {};
}

void Unpack15::remember(std::uint32_t dist, std::uint32_t len) noexcept {
    old_dist_[old_ptr_] = dist;
    old_ptr_ = (old_ptr_ + 1u) & 3u;
    last_len_ = len;
    last_dist_ = dist;
}

} // namespace unrarun::detail::rar4

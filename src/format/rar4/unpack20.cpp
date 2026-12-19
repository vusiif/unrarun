// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar4/unpack20.hpp"

#include <algorithm>
#include <bit>
#include <limits>

namespace unrarun::detail::rar4 {
namespace {

constexpr std::uint64_t kCancelPollMask = 0xFFFu;

constexpr std::array<std::uint16_t, 28> kLBase = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20,
    24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224,
};

constexpr std::array<std::uint8_t, 28> kLBits = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2,
    2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
};

constexpr std::array<std::uint32_t, 48> kOBase = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192,
    256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288,
    16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144,
    327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432,
    851968, 917504, 983040,
};

constexpr std::array<std::uint8_t, 48> kOBits = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
};

constexpr std::array<std::uint16_t, 8> kSBase = {0, 4, 8, 16, 32, 64, 128, 192};
constexpr std::array<std::uint8_t, 8> kSBits = {2, 2, 3, 4, 5, 6, 6, 6};

[[nodiscard]] bool is_cancelled(const std::atomic<bool>* cancel_flag) noexcept {
    return cancel_flag != nullptr && cancel_flag->load(std::memory_order_relaxed);
}

[[nodiscard]] std::uint32_t abs_u32(std::int32_t v) noexcept {
    const auto wide = static_cast<std::int64_t>(v);
    return static_cast<std::uint32_t>(wide < 0 ? -wide : wide);
}

} // namespace

void Unpack20::reset() noexcept {
    levels_.fill(0u);
    audio_block_ = false;
    channels_ = 1u;
    cur_ = 0u;
    audio_.fill(AudioState{});
    channel_delta_ = 0;
    old_.fill(0u);
    last_dist_ = 0u;
    last_len_ = 0u;
    in_block_ = false;
}

VoidResult Unpack20::reserve_window(
    bool solid,
    std::uint64_t unpacked_size,
    std::uint64_t max_dictionary_bytes) {
    const std::uint64_t want = solid
        ? static_cast<std::uint64_t>(kMaxWindow)
        : std::min<std::uint64_t>(unpacked_size, static_cast<std::uint64_t>(kMaxWindow));

    if (solid && win_.pos() > 0u) {
        const auto clamped = static_cast<std::size_t>(
            std::min<std::uint64_t>(want, static_cast<std::uint64_t>(Rar4Window::kMaxWindow)));
        const std::size_t target = std::clamp(
            std::bit_ceil(std::max<std::size_t>(clamped, Rar4Window::kMinWindow)),
            Rar4Window::kMinWindow,
            Rar4Window::kMaxWindow);
        if (win_.size() < target) {
            if (max_dictionary_bytes > 0u && target > max_dictionary_bytes) {
                return std::unexpected(make_error(
                    ErrorCode::LimitExceeded,
                    "RAR20 dictionary window exceeds configured max_dictionary_bytes"));
            }
            const std::uint64_t old_pos = win_.pos();
            const std::uint64_t saved_len = std::min<std::uint64_t>(
                old_pos, static_cast<std::uint64_t>(win_.size()));
            const std::uint64_t saved_from = old_pos - saved_len;
            std::vector<std::uint8_t> saved;
            saved.reserve(static_cast<std::size_t>(saved_len));
            win_.gather(saved_from, old_pos, saved);
            if (auto r = win_.reserve(want, max_dictionary_bytes); !r) {
                return r;
            }
            win_.reset();
            for (std::uint8_t b : saved) {
                win_.put(b);
            }
            win_.set_written(win_.pos());
            return {};
        }
    }

    return win_.reserve(want, max_dictionary_bytes);
}

VoidResult Unpack20::decode(
    Rar4ByteSource& src,
    std::uint64_t unpacked_size,
    bool solid,
    const DecodeLimits& limits,
    const std::atomic<bool>* cancel_flag,
    const std::function<VoidResult(std::span<const std::uint8_t>)>& emit) {
    if (is_cancelled(cancel_flag)) {
        return std::unexpected(make_error(ErrorCode::Cancelled, "RAR20 decode cancelled"));
    }

    if (!solid) {
        reset();
        win_.reset();
    }

    if (auto r = reserve_window(solid, unpacked_size, limits.max_dictionary_bytes); !r) {
        return r;
    }

    if (unpacked_size == 0u) {
        return {};
    }

    if (win_.pos() > std::numeric_limits<std::uint64_t>::max() - unpacked_size) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 unpacked size overflow"));
    }

    Rar4BitInput inp(inbuf_, src);
    const std::uint64_t limit = win_.pos() + unpacked_size;
    const std::uint64_t slice = std::max<std::uint64_t>(
        1u,
        std::min<std::uint64_t>(static_cast<std::uint64_t>(win_.size()) / 4u, std::uint64_t{1} << 20));
    std::uint64_t steps = 0u;

    while (win_.pos() < limit) {
        if (is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "RAR20 decode cancelled"));
        }
        if (!in_block_) {
            if (auto r = read_tables(inp); !r) {
                return r;
            }
            in_block_ = true;
        }
        const std::uint64_t end = std::min<std::uint64_t>(limit, win_.pos() + slice);
        if (audio_block_) {
            if (auto r = run_audio(inp, end, cancel_flag, steps); !r) {
                return r;
            }
        } else {
            if (auto r = run_lz(inp, end, limit, cancel_flag, steps); !r) {
                return r;
            }
        }
        if (inp.overrun()) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 packed data ends early"));
        }
        if (auto r = win_.emit(win_.written(), win_.pos(), emit); !r) {
            return r;
        }
        win_.set_written(win_.pos());
    }

    // A solid member that follows may continue with a table announced right after this member.
    if (auto tail = read_last_tables(inp); !tail) {
        const ErrorCode code = tail.error().code;
        if (code == ErrorCode::IoError || code == ErrorCode::Cancelled) {
            return tail;
        }
    }
    return {};
}

VoidResult Unpack20::read_last_tables(Rar4BitInput& inp) {
    if (auto r = inp.need(); !r) {
        return r;
    }
    if (inp.bits_left() < 40u) {
        return {};
    }
    const std::uint32_t sym = audio_block_ ? audio_tables_[cur_].decode(inp) : main_.decode(inp);
    if ((audio_block_ && sym == 256u) || (!audio_block_ && sym == 269u)) {
        if (auto r = read_tables(inp); !r) {
            return r;
        }
        in_block_ = true;
    }
    return {};
}

VoidResult Unpack20::read_tables(Rar4BitInput& inp) {
    if (auto r = inp.need(); !r) {
        return r;
    }
    const std::uint32_t field = inp.peek32() >> 16u;
    const bool new_audio_block = (field & 0x8000u) != 0u;
    const bool keep = (field & 0x4000u) != 0u;
    inp.skip(2u);

    std::size_t new_channels = channels_;
    std::size_t new_cur = cur_;
    std::size_t total = kTable;
    if (new_audio_block) {
        new_channels = static_cast<std::size_t>((field >> 12u) & 3u) + 1u;
        if (new_cur >= new_channels) {
            new_cur = 0u;
        }
        inp.skip(2u);
        total = kAudio * new_channels;
    }

    std::array<std::uint8_t, 19> level_lengths{};
    for (std::uint8_t& l : level_lengths) {
        if (auto r = inp.need(); !r) {
            return r;
        }
        l = static_cast<std::uint8_t>(inp.bits(4u));
    }
    auto lh_res = Rar4Huff::build(level_lengths);
    if (!lh_res) {
        return std::unexpected(lh_res.error());
    }
    const Rar4Huff& lh = *lh_res;

    std::array<std::uint8_t, kLevels> new_levels{};
    std::size_t p = 0u;
    while (p < total) {
        if (auto r = inp.need(); !r) {
            return r;
        }
        const std::uint32_t sym = lh.decode(inp);
        if (sym < 16u) {
            const std::uint8_t base = keep ? levels_[p] : std::uint8_t{0};
            new_levels[p] = static_cast<std::uint8_t>((static_cast<std::uint32_t>(base) + sym) & 0xFu);
            ++p;
        } else if (sym == 16u) {
            if (p == 0u) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 table repeat at start"));
            }
            const std::size_t n = std::size_t{3} + static_cast<std::size_t>(inp.bits(2u));
            const std::uint8_t v = new_levels[p - 1u];
            const std::size_t e = std::min(p + n, total);
            std::fill(new_levels.begin() + static_cast<std::ptrdiff_t>(p),
                      new_levels.begin() + static_cast<std::ptrdiff_t>(e),
                      v);
            p = e;
        } else if (sym == 17u || sym == 18u) {
            const std::size_t n = (sym == 17u)
                ? (std::size_t{3} + static_cast<std::size_t>(inp.bits(3u)))
                : (std::size_t{11} + static_cast<std::size_t>(inp.bits(7u)));
            const std::size_t e = std::min(p + n, total);
            std::fill(new_levels.begin() + static_cast<std::ptrdiff_t>(p),
                      new_levels.begin() + static_cast<std::ptrdiff_t>(e),
                      std::uint8_t{0});
            p = e;
        } else {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 invalid code length symbol"));
        }
    }

    if (inp.overrun()) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 packed data ends early"));
    }

    if (new_audio_block) {
        std::array<Rar4Huff, 4> new_audio_tables{};
        for (std::size_t c = 0; c < new_channels; ++c) {
            auto tbl = Rar4Huff::build(std::span<const std::uint8_t>(new_levels.data() + c * kAudio, kAudio));
            if (!tbl) {
                return std::unexpected(tbl.error());
            }
            new_audio_tables[c] = std::move(*tbl);
        }
        audio_block_ = true;
        channels_ = new_channels;
        cur_ = new_cur;
        levels_ = new_levels;
        audio_tables_ = std::move(new_audio_tables);
    } else {
        auto new_main = Rar4Huff::build(std::span<const std::uint8_t>(new_levels.data(), kMain));
        if (!new_main) {
            return std::unexpected(new_main.error());
        }
        auto new_offs = Rar4Huff::build(std::span<const std::uint8_t>(new_levels.data() + kMain, kOffs));
        if (!new_offs) {
            return std::unexpected(new_offs.error());
        }
        auto new_lens = Rar4Huff::build(std::span<const std::uint8_t>(new_levels.data() + kMain + kOffs, kLens));
        if (!new_lens) {
            return std::unexpected(new_lens.error());
        }
        audio_block_ = false;
        levels_ = new_levels;
        main_ = std::move(*new_main);
        offs_ = std::move(*new_offs);
        lens_ = std::move(*new_lens);
    }
    return {};
}

VoidResult Unpack20::run_audio(
    Rar4BitInput& inp,
    std::uint64_t end,
    const std::atomic<bool>* cancel_flag,
    std::uint64_t& steps) {
    while (win_.pos() < end) {
        if ((steps++ & kCancelPollMask) == 0u && is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "RAR20 decode cancelled"));
        }
        if (auto r = inp.need(); !r) {
            return r;
        }
        const std::uint32_t sym = audio_tables_[cur_].decode(inp);
        if (sym == 256u) {
            in_block_ = false;
            return {};
        }
        if (sym > 255u) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 invalid audio symbol"));
        }
        const std::uint8_t b = audio_byte(static_cast<std::uint8_t>(sym));
        win_.put(b);
        ++cur_;
        if (cur_ == channels_) {
            cur_ = 0u;
        }
    }
    return {};
}

std::uint8_t Unpack20::audio_byte(std::uint8_t delta) noexcept {
    AudioState& st = audio_[cur_];
    st.count = st.count + 1u;
    st.d[3] = st.d[2];
    st.d[2] = st.d[1];
    st.d[1] = st.last_delta - st.d[0];
    st.d[0] = st.last_delta;

    const std::int32_t pred =
        8 * st.last_char +
        st.k[0] * st.d[0] +
        st.k[1] * st.d[1] +
        st.k[2] * st.d[2] +
        st.k[3] * st.d[3] +
        st.k[4] * channel_delta_;
    const auto pred_byte = static_cast<std::uint8_t>(static_cast<std::uint32_t>(pred >> 3) & 0xFFu);
    const auto byte = static_cast<std::uint8_t>(pred_byte - delta);

    const std::int32_t d = static_cast<std::int32_t>(std::bit_cast<std::int8_t>(delta)) * 8;
    const std::int32_t cd = channel_delta_;
    const std::int32_t d1 = st.d[0];
    const std::int32_t d2 = st.d[1];
    const std::int32_t d3 = st.d[2];
    const std::int32_t d4 = st.d[3];

    const std::array<std::int32_t, 11> vals = {
        d, d - d1, d + d1, d - d2, d + d2, d - d3, d + d3, d - d4, d + d4, d - cd, d + cd,
    };
    for (std::size_t slot = 0; slot < vals.size(); ++slot) {
        st.dif[slot] = st.dif[slot] + abs_u32(vals[slot]);
    }

    const auto diff_u8 = static_cast<std::uint8_t>(byte - static_cast<std::uint8_t>(st.last_char));
    channel_delta_ = static_cast<std::int32_t>(std::bit_cast<std::int8_t>(diff_u8));
    st.last_delta = channel_delta_;
    st.last_char = static_cast<std::int32_t>(byte);

    if ((st.count & 0x1Fu) == 0u) {
        std::uint32_t min_dif = st.dif[0];
        std::size_t min_idx = 0u;
        st.dif[0] = 0u;
        for (std::size_t j = 1; j < st.dif.size(); ++j) {
            if (st.dif[j] < min_dif) {
                min_dif = st.dif[j];
                min_idx = j;
            }
            st.dif[j] = 0u;
        }
        if (min_idx > 0u) {
            std::int32_t& k = st.k[(min_idx - 1u) / 2u];
            if ((min_idx & 1u) == 1u) {
                if (k >= -16) {
                    --k;
                }
            } else if (k < 16) {
                ++k;
            }
        }
    }
    return byte;
}

void Unpack20::push_old(std::size_t dist) noexcept {
    old_[3] = old_[2];
    old_[2] = old_[1];
    old_[1] = old_[0];
    old_[0] = dist;
}

VoidResult Unpack20::copy_match(std::size_t len, std::size_t dist, std::uint64_t limit) {
    if (dist == 0u) {
        dist = 1u;
    }
    if (static_cast<std::uint64_t>(len) > limit - win_.pos()) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 match exceeds unpacked size"));
    }
    if (static_cast<std::uint64_t>(dist) > win_.pos()) {
        // Reaches before the start of the stream: the initial window held zeros.
        for (std::size_t i = 0; i < len; ++i) {
            win_.put(0u);
        }
        return {};
    }
    if (!win_.copy(dist, len)) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 match distance out of range"));
    }
    return {};
}

VoidResult Unpack20::run_lz(
    Rar4BitInput& inp,
    std::uint64_t end,
    std::uint64_t limit,
    const std::atomic<bool>* cancel_flag,
    std::uint64_t& steps) {
    while (win_.pos() < end) {
        if ((steps++ & kCancelPollMask) == 0u && is_cancelled(cancel_flag)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "RAR20 decode cancelled"));
        }
        if (auto r = inp.need(); !r) {
            return r;
        }
        const std::uint32_t sym = main_.decode(inp);
        if (sym < 256u) {
            win_.put(static_cast<std::uint8_t>(sym));
            continue;
        }
        if (sym == 256u) {
            if (last_len_ != 0u) {
                const std::size_t l = last_len_;
                const std::size_t d = last_dist_;
                push_old(d);
                if (auto r = copy_match(l, d, limit); !r) {
                    return r;
                }
            }
        } else if (sym >= 257u && sym <= 260u) {
            const std::size_t dist = old_[static_cast<std::size_t>(sym - 257u)];
            const std::uint32_t slot = lens_.decode(inp);
            if (slot >= kLens) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 invalid length code"));
            }
            std::size_t len = static_cast<std::size_t>(kLBase[slot]) + 2u;
            if (kLBits[slot] != 0u) {
                len += static_cast<std::size_t>(inp.bits(kLBits[slot]));
            }
            if (dist >= 0x101u) {
                ++len;
            }
            if (dist >= 0x2000u) {
                ++len;
            }
            if (dist >= 0x40000u) {
                ++len;
            }
            push_old(dist);
            last_dist_ = dist;
            last_len_ = len;
            if (auto r = copy_match(len, dist, limit); !r) {
                return r;
            }
        } else if (sym >= 261u && sym <= 268u) {
            const std::size_t i = static_cast<std::size_t>(sym - 261u);
            const std::size_t dist = static_cast<std::size_t>(kSBase[i]) + 1u +
                                     static_cast<std::size_t>(inp.bits(kSBits[i]));
            push_old(dist);
            last_dist_ = dist;
            last_len_ = 2u;
            if (auto r = copy_match(2u, dist, limit); !r) {
                return r;
            }
        } else if (sym == 269u) {
            in_block_ = false;
            return {};
        } else if (sym >= 270u && sym <= 297u) {
            const std::size_t slot = static_cast<std::size_t>(sym - 270u);
            std::size_t len = static_cast<std::size_t>(kLBase[slot]) + 3u;
            if (kLBits[slot] != 0u) {
                len += static_cast<std::size_t>(inp.bits(kLBits[slot]));
            }
            const std::uint32_t os = offs_.decode(inp);
            if (os >= kOffs) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 invalid offset code"));
            }
            std::size_t dist = static_cast<std::size_t>(kOBase[os]) + 1u;
            if (kOBits[os] != 0u) {
                dist += static_cast<std::size_t>(inp.bits(kOBits[os]));
            }
            if (dist >= 0x2000u) {
                ++len;
            }
            if (dist >= 0x40000u) {
                ++len;
            }
            push_old(dist);
            last_dist_ = dist;
            last_len_ = len;
            if (auto r = copy_match(len, dist, limit); !r) {
                return r;
            }
        } else {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR20 invalid main symbol"));
        }
    }
    return {};
}

} // namespace unrarun::detail::rar4

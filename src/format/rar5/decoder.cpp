// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar5/decoder.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

namespace unrarun::detail {

namespace {

constexpr std::size_t kMainSymbols = 306;
constexpr std::size_t kDistSymbolsV0 = 64;
constexpr std::size_t kDistSymbolsV1 = 80;
constexpr std::size_t kAlignSymbols = 16;
constexpr std::size_t kLenSymbols = 44;
constexpr std::size_t kMaxMatch = 4100;
constexpr std::size_t kSlack = kMaxMatch + 64 + 4096;
constexpr std::uint64_t kFlushChunk = std::uint64_t{256} << 10;

constexpr std::array<std::uint32_t, kLenSymbols> make_len_base() noexcept {
    std::array<std::uint32_t, kLenSymbols> t{};
    for (std::size_t s = 0; s < kLenSymbols; ++s) {
        if (s < 8) {
            t[s] = static_cast<std::uint32_t>(s + 2);
        } else {
            const std::uint32_t shift = static_cast<std::uint32_t>((s >> 2u) - 1u);
            t[s] = ((4u | static_cast<std::uint32_t>(s & 3u)) << shift) + 2u;
        }
    }
    return t;
}

constexpr std::array<std::uint8_t, kLenSymbols> make_len_bits() noexcept {
    std::array<std::uint8_t, kLenSymbols> t{};
    for (std::size_t s = 0; s < kLenSymbols; ++s) {
        t[s] = (s < 8) ? 0u : static_cast<std::uint8_t>((s >> 2u) - 1u);
    }
    return t;
}

inline constexpr auto kLenBase = make_len_base();
inline constexpr auto kLenBits = make_len_bits();

inline bool is_cancelled(const ExtractOptions& opts) noexcept {
    return opts.cancel_flag != nullptr && opts.cancel_flag->load(std::memory_order_relaxed);
}

inline Error map_truncated_error(Error err, const char* message) {
    if (err.code == ErrorCode::UnexpectedEof) {
        return make_error(ErrorCode::CorruptData, message);
    }
    return err;
}

std::uint32_t read_filter_number(BitReader& br) noexcept {
    const std::uint32_t count = br.read_bits_refill(2) + 1u;
    std::uint32_t v = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        v |= br.read_bits_refill(8) << (i * 8u);
    }
    return v;
}

} // namespace

VoidResult Rar5Decoder::ensure_window(
    std::uint64_t dict_size,
    bool solid,
    const DecodeLimits& limits) {
    if (dict_size == 0) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR5 dictionary size is zero"));
    }
    if (dict_size > limits.max_dictionary_bytes) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "RAR5 dictionary size exceeds DecodeLimits"));
    }

    const std::uint64_t reach = std::min(dict_size, group_output_hint_);
    const std::uint64_t filter_room = std::min<std::uint64_t>(limits.max_filter_block_bytes, group_output_hint_);
    constexpr std::uint64_t kFixedOverhead = kFlushChunk + (std::uint64_t{64} << 10);
    const std::uint64_t max_want = static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max() - kSlack);
    if (max_want < kFixedOverhead ||
        reach > max_want - kFixedOverhead ||
        filter_room > max_want - kFixedOverhead - reach) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "RAR5 window size overflows address space"));
    }
    const std::size_t want = static_cast<std::size_t>(reach + filter_room + kFixedOverhead);
    const std::uint64_t cur = pos();

    if (want <= w_) {
        if (!solid) {
            lap_ = cur;
            wp_ = 0;
            stream_start_ = cur;
        }
        return {};
    }

    std::vector<std::uint8_t> next_win(want + kSlack, 0u);
    std::size_t keep = 0;
    if (solid && w_ != 0) {
        const std::uint64_t avail = cur - stream_start_;
        keep = static_cast<std::size_t>(std::min<std::uint64_t>(w_, avail));
        if (keep > 0) {
            const std::size_t start_idx = ring_idx(cur - keep);
            const std::size_t first = std::min(keep, w_ - start_idx);
            std::memcpy(next_win.data(), win_.data() + start_idx, first);
            if (first < keep) {
                std::memcpy(next_win.data() + first, win_.data(), keep - first);
            }
        }
    } else {
        stream_start_ = cur;
    }

    win_ = std::move(next_win);
    w_ = want;
    lap_ = cur - keep;
    wp_ = keep;
    return {};
}

Result<std::optional<Rar5Decoder::BlockHeader>> Rar5Decoder::read_block(
    PackedInput& input,
    const ExtractOptions& extract_opts) {
    std::array<std::byte, 2> head{};
    auto first = input.read(std::span<std::byte>(head.data(), 1));
    if (!first) return std::unexpected(first.error());
    if (*first == 0) {
        return std::optional<BlockHeader>{std::nullopt};
    }
    if (auto rest = input.read_exact(std::span<std::byte>(head.data() + 1, 1)); !rest) {
        return std::unexpected(map_truncated_error(std::move(rest.error()), "truncated RAR5 block header"));
    }

    const auto flags = std::to_integer<std::uint8_t>(head[0]);
    const auto check = std::to_integer<std::uint8_t>(head[1]);
    const std::size_t size_bytes = static_cast<std::size_t>((flags >> 3u) & 3u) + 1u;
    if (size_bytes == 4) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR5 block size field"));
    }

    std::array<std::byte, 3> sz_raw{};
    if (auto r = input.read_exact(std::span<std::byte>(sz_raw.data(), size_bytes)); !r) {
        return std::unexpected(map_truncated_error(std::move(r.error()), "truncated RAR5 block size"));
    }

    std::uint8_t x = static_cast<std::uint8_t>(flags ^ check);
    std::size_t payload_size = 0;
    for (std::size_t i = 0; i < size_bytes; ++i) {
        const auto b = std::to_integer<std::uint8_t>(sz_raw[i]);
        x = static_cast<std::uint8_t>(x ^ b);
        payload_size |= static_cast<std::size_t>(b) << (i * 8u);
    }
    if (x != 0x5Au) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 block header checksum mismatch"));
    }
    if (payload_size == 0) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "zero-length RAR5 block"));
    }

    // Read block payload incrementally so a truncated stream claiming 16 MiB does not cause upfront OOM.
    block_payload_.clear();
    constexpr std::size_t kInitialReserveCap = std::size_t{64} << 10;
    block_payload_.reserve(std::min(payload_size, kInitialReserveCap) + BitReader::kPadBytes);
    std::size_t remaining = payload_size;
    while (remaining > 0) {
        if (is_cancelled(extract_opts)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "extraction cancelled"));
        }
        const std::size_t chunk = std::min(remaining, kInitialReserveCap);
        const std::size_t old_size = block_payload_.size();
        block_payload_.resize(old_size + chunk);
        auto dst = std::as_writable_bytes(std::span<std::uint8_t>(block_payload_.data() + old_size, chunk));
        if (auto r = input.read_exact(dst); !r) {
            return std::unexpected(map_truncated_error(std::move(r.error()), "truncated RAR5 block payload"));
        }
        remaining -= chunk;
    }
    block_payload_.resize(payload_size + BitReader::kPadBytes, 0u);

    const std::size_t bit_size = (payload_size - 1u) * 8u + static_cast<std::size_t>(flags & 7u) + 1u;

    return std::optional<BlockHeader>{BlockHeader{
        .is_last = (flags & 0x40u) != 0u,
        .has_tables = (flags & 0x80u) != 0u,
        .bit_size = bit_size,
    }};
}

Result<Rar5Decoder::Tables> Rar5Decoder::read_tables(
    BitReader& br,
    std::size_t end_bit,
    std::uint8_t effective_algo) {
    std::array<std::uint8_t, 20> level_lens{};
    std::size_t i = 0;
    while (i < 20) {
        const auto l = static_cast<std::uint8_t>(br.read_bits_refill(4));
        if (l == 15u) {
            const std::size_t count = br.read_bits_refill(4);
            if (count == 0) {
                level_lens[i++] = 15u;
            } else {
                const std::size_t zeros = count + 2u;
                for (std::size_t z = 0; z < zeros && i < 20; ++z) {
                    level_lens[i++] = 0u;
                }
            }
        } else {
            level_lens[i++] = l;
        }
    }

    auto level_table = HuffmanTable::build(level_lens);
    if (!level_table) {
        return std::unexpected(level_table.error());
    }

    const std::size_t dist_size = (effective_algo == 0u) ? kDistSymbolsV0 : kDistSymbolsV1;
    const std::size_t total = kMainSymbols + dist_size + kAlignSymbols + kLenSymbols;
    std::vector<std::uint8_t> lens(total, 0u);

    i = 0;
    while (i < total) {
        if (br.bit_pos() > end_bit) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 Huffman tables run past block end"));
        }
        br.refill();
        const std::uint32_t sym = level_table->decode(br);
        if (sym <= 15u) {
            lens[i++] = static_cast<std::uint8_t>(sym);
        } else if (sym == 16u || sym == 17u) {
            if (i == 0) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 Huffman repeat code at index 0"));
            }
            const std::size_t count = (sym == 16u)
                ? (3u + br.read_bits(3))
                : (11u + br.read_bits(7));
            const std::uint8_t prev = lens[i - 1];
            const std::size_t end = std::min(i + count, total);
            std::fill(lens.begin() + static_cast<std::ptrdiff_t>(i),
                      lens.begin() + static_cast<std::ptrdiff_t>(end),
                      prev);
            i = end;
        } else if (sym == 18u || sym == 19u) {
            const std::size_t count = (sym == 18u)
                ? (3u + br.read_bits(3))
                : (11u + br.read_bits(7));
            i = std::min(i + count, total);
        } else {
            return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR5 level Huffman symbol"));
        }
    }

    if (br.bit_pos() > end_bit) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 Huffman tables exceed block bits"));
    }

    const auto main_span = std::span<const std::uint8_t>(lens.data(), kMainSymbols);
    const auto dist_span = std::span<const std::uint8_t>(lens.data() + kMainSymbols, dist_size);
    const auto align_span = std::span<const std::uint8_t>(lens.data() + kMainSymbols + dist_size, kAlignSymbols);
    const auto len_span = std::span<const std::uint8_t>(
        lens.data() + kMainSymbols + dist_size + kAlignSymbols, kLenSymbols);

    auto main_t = HuffmanTable::build(main_span);
    if (!main_t) return std::unexpected(main_t.error());
    auto dist_t = HuffmanTable::build(dist_span);
    if (!dist_t) return std::unexpected(dist_t.error());
    auto align_t = HuffmanTable::build(align_span);
    if (!align_t) return std::unexpected(align_t.error());
    auto len_t = HuffmanTable::build(len_span);
    if (!len_t) return std::unexpected(len_t.error());

    bool align_mode = false;
    for (const std::uint8_t l : align_span) {
        if (l != 4u) {
            align_mode = true;
            break;
        }
    }

    return Tables{
        .main = std::move(*main_t),
        .dist = std::move(*dist_t),
        .align = std::move(*align_t),
        .len = std::move(*len_t),
        .align_mode = align_mode,
        .dist_count = static_cast<std::uint32_t>(dist_size),
    };
}

VoidResult Rar5Decoder::read_filter(BitReader& br, const DecodeLimits& limits) {
    const std::uint32_t offset = read_filter_number(br);
    const std::uint32_t length = read_filter_number(br);
    const std::uint32_t raw_type = br.read_bits_refill(3);

    Rar5Filter f;
    const std::uint64_t cur_pos = pos();
    if (offset > UINT64_MAX - cur_pos) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 filter offset overflow"));
    }
    f.start = cur_pos + offset;
    if (length > UINT64_MAX - f.start) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 filter end overflow"));
    }
    f.length = length;
    switch (raw_type) {
        case 0u:
            f.kind = Rar5FilterKind::Delta;
            f.channels = br.read_bits_refill(5) + 1u;
            break;
        case 1u:
            f.kind = Rar5FilterKind::E8;
            break;
        case 2u:
            f.kind = Rar5FilterKind::E8E9;
            break;
        case 3u:
            f.kind = Rar5FilterKind::Arm;
            break;
        default:
            return std::unexpected(make_error(ErrorCode::CorruptData, "unknown RAR5 filter type"));
    }

    if (length > limits.max_filter_block_bytes) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "RAR5 filter block exceeds limit"));
    }
    if (filters_.size() >= limits.max_queued_filters) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "RAR5 queued filter count exceeds limit"));
    }
    if (filters_.empty() || f.start >= filters_.back().start) {
        filters_.push_back(f);
    } else {
        const auto pos_it = std::upper_bound(
            filters_.begin(),
            filters_.end(),
            f.start,
            [](std::uint64_t start, const Rar5Filter& existing) noexcept {
                return start < existing.start;
            });
        filters_.insert(pos_it, f);
    }
    return {};
}

void Rar5Decoder::copy_match_internal(std::uint64_t dist, std::size_t len) noexcept {
    // Caller guarantees wp_ < w_ and len <= kMaxMatch and win_.size() == w_ + kSlack.
    const std::uint64_t avail_history = pos() - stream_start_;
    if (dist > avail_history) {
        // Pre-history bytes read as zero per RAR5 specification; handle byte-by-byte safely.
        for (std::size_t i = 0; i < len; ++i) {
            const std::uint64_t cur = lap_ + wp_;
            if (dist > cur - stream_start_) {
                win_[wp_] = 0u;
            } else {
                const std::uint64_t src_abs = cur - dist;
                win_[wp_] = (src_abs >= lap_)
                    ? win_[static_cast<std::size_t>(src_abs - lap_)]
                    : win_[static_cast<std::size_t>(src_abs + w_ - lap_)];
            }
            ++wp_;
        }
        return;
    }

    std::uint8_t* dst = win_.data() + wp_;
    if (dist <= wp_) {
        const std::uint8_t* src = win_.data() + (wp_ - static_cast<std::size_t>(dist));
        if (dist >= len) {
            std::memcpy(dst, src, len);
        } else if (dist == 1) {
            std::memset(dst, src[0], len);
        } else {
            for (std::size_t i = 0; i < len; ++i) {
                dst[i] = src[i];
            }
        }
    } else {
        const std::size_t d = static_cast<std::size_t>((dist > w_) ? (dist % w_) : dist);
        std::size_t s = wp_ + w_ - d;
        if (s + len <= w_ && wp_ + len <= s) {
            std::memcpy(dst, win_.data() + s, len);
        } else {
            for (std::size_t i = 0; i < len; ++i) {
                if (s >= w_) {
                    s -= w_;
                }
                dst[i] = win_[s++];
            }
        }
    }
    wp_ += len;
}

void Rar5Decoder::wrap_window() noexcept {
    const std::size_t over = wp_ - w_;
    if (over > 0) {
        std::memcpy(win_.data(), win_.data() + w_, over);
    }
    wp_ = over;
    lap_ += w_;
}

VoidResult Rar5Decoder::run_loop(
    BitReader& br,
    const Tables& tables,
    std::size_t end_bit,
    std::size_t stop_wp,
    std::uint64_t dict_size,
    const DecodeLimits& limits) {
    while (wp_ < stop_wp && br.bit_pos() < end_bit) {
        br.refill();
        const std::uint32_t sym = tables.main.decode(br);
        if (sym < 256u) {
            win_[wp_++] = static_cast<std::uint8_t>(sym);
            continue;
        }
        if (sym >= 262u) {
            if (sym >= kMainSymbols) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR5 main Huffman symbol"));
            }
            const std::size_t lslot = sym - 262u;
            std::size_t len = kLenBase[lslot] + br.read_bits(kLenBits[lslot]);
            const std::uint32_t dslot = tables.dist.decode(br);
            if (dslot >= tables.dist_count) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR5 distance Huffman symbol"));
            }
            br.refill();
            std::uint64_t dist = 0;
            if (dslot < 4u) {
                dist = static_cast<std::uint64_t>(dslot) + 1u;
            } else {
                const std::uint32_t nb = (dslot - 2u) >> 1u;
                const std::uint64_t base = (std::uint64_t{2u | (dslot & 1u)} << nb) + 1u;
                if (nb >= 4u && tables.align_mode) {
                    const std::uint32_t extra = nb - 4u;
                    std::uint64_t hi = 0u;
                    if (extra > 32u) {
                        const std::uint64_t hi_top = static_cast<std::uint64_t>(br.read_bits(extra - 32u));
                        br.refill();
                        const std::uint64_t hi_bot = static_cast<std::uint64_t>(br.read_bits(32u));
                        hi = (hi_top << 32u) | hi_bot;
                    } else if (extra > 0u) {
                        hi = static_cast<std::uint64_t>(br.read_bits(extra));
                    }
                    const std::uint32_t lo = tables.align.decode(br);
                    if (lo >= kAlignSymbols) {
                        return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR5 align symbol"));
                    }
                    dist = base + ((hi << 4u) | lo);
                } else if (nb > 32u) {
                    const std::uint64_t hi = br.read_bits(nb - 32u);
                    br.refill();
                    const std::uint64_t lo = br.read_bits(32u);
                    dist = base + ((hi << 32u) | lo);
                } else {
                    dist = base + br.read_bits(nb);
                }
            }
            if (dist > 0x100u) ++len;
            if (dist > 0x2000u) ++len;
            if (dist > 0x40000u) ++len;
            if (dist == 0 || dist > dict_size) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 match distance exceeds dictionary"));
            }

            reps_ = {dist, reps_[0], reps_[1], reps_[2]};
            last_len_ = len;
            copy_match_internal(dist, len);
            continue;
        }

        if (sym == 256u) {
            if (auto r = read_filter(br, limits); !r) {
                return r;
            }
            if (br.bit_pos() > end_bit) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 filter runs past block end"));
            }
            continue;
        }
        if (sym == 257u) {
            if (last_len_ != 0) {
                if (reps_[0] == 0 || reps_[0] > dict_size) {
                    return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR5 repeat distance"));
                }
                copy_match_internal(reps_[0], last_len_);
            }
            continue;
        }

        // sym in 258..261: repeat distance reps_[0..3] with length from length table
        const std::size_t rep_idx = sym - 258u;
        const std::uint64_t dist = reps_[rep_idx];
        if (dist == 0 || dist > dict_size) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 repeat distance before any match"));
        }
        const std::uint32_t lslot = tables.len.decode(br);
        if (lslot >= kLenSymbols) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR5 length Huffman symbol"));
        }
        const std::size_t len = kLenBase[lslot] + br.read_bits(kLenBits[lslot]);
        for (std::size_t k = rep_idx; k > 0; --k) {
            reps_[k] = reps_[k - 1];
        }
        reps_[0] = dist;
        last_len_ = len;
        copy_match_internal(dist, len);
    }
    if (br.bit_pos() > end_bit) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 symbol runs past block end"));
    }
    return {};
}

VoidResult Rar5Decoder::emit_raw(
    std::uint64_t from,
    std::uint64_t to,
    const OutputCallback& on_output) const {
    if (from >= to) {
        return {};
    }
    const std::size_t a = ring_idx(from);
    const std::size_t n = static_cast<std::size_t>(to - from);
    if (a + n <= w_) {
        return on_output(std::as_bytes(std::span<const std::uint8_t>(win_.data() + a, n)));
    }
    const std::size_t first = w_ - a;
    if (auto r = on_output(std::as_bytes(std::span<const std::uint8_t>(win_.data() + a, first))); !r) {
        return r;
    }
    return on_output(std::as_bytes(std::span<const std::uint8_t>(win_.data(), n - first)));
}

void Rar5Decoder::collect_raw(
    std::uint64_t from,
    std::uint64_t to,
    std::vector<std::uint8_t>& dst) const {
    const std::size_t a = ring_idx(from);
    const std::size_t n = static_cast<std::size_t>(to - from);
    dst.resize(n);
    if (a + n <= w_) {
        std::memcpy(dst.data(), win_.data() + a, n);
    } else {
        const std::size_t first = w_ - a;
        std::memcpy(dst.data(), win_.data() + a, first);
        std::memcpy(dst.data() + first, win_.data(), n - first);
    }
}

VoidResult Rar5Decoder::flush_upto(std::uint64_t upto, const OutputCallback& on_output) {
    while (flushed_ < upto) {
        if (!filters_.empty()) {
            const Rar5Filter f = filters_.front();
            if (f.length == 0 || f.start < flushed_) {
                filters_.pop_front();
                continue;
            }
            if (f.start < upto) {
                if (flushed_ < f.start) {
                    if (auto r = emit_raw(flushed_, f.start, on_output); !r) {
                        return r;
                    }
                    flushed_ = f.start;
                }
                const std::uint64_t fend = f.start + f.length;
                if (fend > upto) {
                    // Wait until the entire filter block has been decoded.
                    return {};
                }
                collect_raw(f.start, fend, filter_buf_);
                apply_rar5_filter(f, filter_buf_, f.start - file_start_, filter_scratch_);
                if (auto r = on_output(std::as_bytes(std::span<const std::uint8_t>(filter_buf_))); !r) {
                    return r;
                }
                flushed_ = fend;
                filters_.pop_front();
                continue;
            }
        }
        if (auto r = emit_raw(flushed_, upto, on_output); !r) {
            return r;
        }
        flushed_ = upto;
    }
    return {};
}

VoidResult Rar5Decoder::decode_file(
    PackedInput& input,
    std::uint64_t unpacked_size,
    bool size_unknown,
    std::uint64_t dict_size,
    std::uint8_t effective_algo,
    bool solid,
    const DecodeLimits& limits,
    const ExtractOptions& extract_opts,
    const OutputCallback& on_output) {
    if (effective_algo > 1u) {
        return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unsupported RAR5 algorithm version"));
    }
    if (!size_unknown && limits.max_entry_unpacked_bytes > 0 && unpacked_size > limits.max_entry_unpacked_bytes) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "entry unpacked size exceeds DecodeLimits"));
    }

    if (!solid) {
        reps_.fill(0u);
        last_len_ = 0;
        tables_.reset();
    }

    if (auto r = ensure_window(dict_size, solid, limits); !r) {
        return r;
    }

    filters_.clear();
    file_start_ = pos();
    flushed_ = file_start_;
    if (!size_unknown && unpacked_size > UINT64_MAX - file_start_) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "entry unpacked size overflows stream offset"));
    }
    const std::uint64_t file_end = size_unknown ? UINT64_MAX : (file_start_ + unpacked_size);

    while (pos() < file_end) {
        if (is_cancelled(extract_opts)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "extraction cancelled"));
        }

        auto blk_res = read_block(input, extract_opts);
        if (!blk_res) {
            return std::unexpected(blk_res.error());
        }
        if (!blk_res->has_value()) {
            if (size_unknown) {
                break;
            }
            return std::unexpected(make_error(ErrorCode::CorruptData, "compressed RAR5 stream ended early"));
        }
        const BlockHeader block = **blk_res;
        BitReader br(block_payload_);

        if (block.has_tables) {
            auto tbl_res = read_tables(br, block.bit_size, effective_algo);
            if (!tbl_res) {
                return std::unexpected(tbl_res.error());
            }
            tables_ = std::make_unique<Tables>(std::move(*tbl_res));
        }
        if (!tables_) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR5 block missing Huffman tables"));
        }

        while (true) {
            if (is_cancelled(extract_opts)) {
                return std::unexpected(make_error(ErrorCode::Cancelled, "extraction cancelled"));
            }
            const std::uint64_t cur = pos();
            if (limits.max_entry_unpacked_bytes > 0 && (cur - file_start_) > limits.max_entry_unpacked_bytes) {
                return std::unexpected(make_error(ErrorCode::LimitExceeded, "decompressed output exceeds DecodeLimits"));
            }

            const std::uint64_t stop = std::min(file_end, cur + kFlushChunk);
            const std::size_t stop_wp = static_cast<std::size_t>(std::min<std::uint64_t>(stop - lap_, w_));
            if (auto r = run_loop(br, *tables_, block.bit_size, stop_wp, dict_size, limits); !r) {
                return r;
            }
            if (!size_unknown && pos() > file_end) {
                wp_ = static_cast<std::size_t>(file_end - lap_);
            }
            if (wp_ >= w_) {
                wrap_window();
            }
            const std::uint64_t upto = std::min(pos(), file_end);
            if (auto r = flush_upto(upto, on_output); !r) {
                return r;
            }
            if (br.bit_pos() >= block.bit_size || pos() >= file_end) {
                break;
            }
        }

        if (block.is_last) {
            break;
        }
    }

    const std::uint64_t final_end = size_unknown ? pos() : file_end;
    if (!size_unknown && pos() < final_end) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "compressed RAR5 data shorter than unpacked size"));
    }

    for (const Rar5Filter& f : filters_) {
        if (f.length > 0 && (f.start >= final_end || f.length > final_end - f.start)) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "unapplied RAR5 filter extends past end of file"));
        }
    }
    return flush_upto(final_end, on_output);
}

VoidResult Rar5Decoder::copy_stored(
    PackedInput& input,
    std::uint64_t unpacked_size,
    const ExtractOptions& extract_opts,
    const OutputCallback& on_output) {
    constexpr std::size_t kBufSize = std::size_t{256} << 10;
    std::vector<std::byte> buf(static_cast<std::size_t>(std::min<std::uint64_t>(unpacked_size, kBufSize)));
    std::uint64_t remaining = unpacked_size;
    while (remaining > 0) {
        if (is_cancelled(extract_opts)) {
            return std::unexpected(make_error(ErrorCode::Cancelled, "extraction cancelled"));
        }
        const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buf.size()));
        if (auto r = input.read_exact(std::span<std::byte>(buf.data(), chunk)); !r) {
            return r;
        }
        if (auto r = on_output(std::span<const std::byte>(buf.data(), chunk)); !r) {
            return r;
        }
        remaining -= chunk;
    }
    return {};
}

} // namespace unrarun::detail

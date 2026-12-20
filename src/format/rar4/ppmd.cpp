// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar4/ppmd.hpp"

#include "core/endian.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>

namespace unrarun::detail::rar4 {
namespace {

constexpr std::array<std::uint16_t, 8> kInitBinEsc = {
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
};

constexpr std::array<std::uint8_t, 16> kExpEscape = {
    25u, 14u, 9u, 7u, 5u, 5u, 4u, 4u, 4u, 3u, 3u, 3u, 2u, 2u, 2u, 2u,
};

[[nodiscard]] inline std::uint16_t read_le16_u8(const std::uint8_t* p) noexcept {
    std::uint16_t v = 0u;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    return v;
}

inline void write_le16_u8(std::uint8_t* p, std::uint16_t v) noexcept {
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

[[nodiscard]] Error corrupt(const char* msg) {
    return make_error(ErrorCode::CorruptData, msg);
}

} // namespace

PpmdModel::PpmdModel() noexcept {
    init_tables();
}

void PpmdModel::init_tables() noexcept {
    std::size_t k = 0u;
    for (std::size_t i = 0u; i < kNumIndexes; ++i) {
        const std::size_t step = (i >= 12u) ? 4u : ((i >> 2u) + 1u);
        for (std::size_t j = 0u; j < step; ++j) {
            units2indx_[k] = static_cast<std::uint8_t>(i);
            ++k;
        }
        indx2units_[i] = static_cast<std::uint8_t>(k);
    }

    ns2bsindx_.fill(6u);
    ns2bsindx_[0] = 0u;
    ns2bsindx_[1] = 2u;
    for (std::size_t i = 2u; i < 11u; ++i) {
        ns2bsindx_[i] = 4u;
    }

    ns2indx_[0] = 0u;
    ns2indx_[1] = 1u;
    ns2indx_[2] = 2u;
    std::uint32_t m = 3u;
    std::uint32_t rem = 1u;
    for (std::size_t i = 3u; i < 256u; ++i) {
        ns2indx_[i] = static_cast<std::uint8_t>(m);
        --rem;
        if (rem == 0u) {
            ++m;
            rem = m - 2u;
        }
    }

    hb2flag_.fill(0u);
    for (std::size_t i = 0x40u; i < 256u; ++i) {
        hb2flag_[i] = 8u;
    }
}

void PpmdModel::clear() noexcept {
    std::vector<std::uint8_t>{}.swap(mem_);
    size_ = 0u;
    align_ = 0u;
    text_ = 0u;
    units_start_ = 0u;
    lo_unit_ = 0u;
    hi_unit_ = 0u;
    glue_count_ = 0u;
    free_list_.fill(0u);
    min_context_ = 0u;
    max_context_ = 0u;
    found_state_ = 0u;
    order_fall_ = 0u;
    init_esc_ = 0u;
    prev_success_ = 0u;
    max_order_ = 0u;
    hi_bits_flag_ = 0u;
    run_length_ = 0;
    init_rl_ = 0;
    bin_summ_ = {};
    see_ = {};
    range_ = 0u;
    code_ = 0u;
    low_ = 0u;
    esc_char_ = kDefaultEscapeChar;
    ready_ = false;
    corrupt_ = false;
    memory_limit_exceeded_ = false;
}

// ---- bounds-checked arena access ----

bool PpmdModel::check_range(std::uint32_t off, std::size_t len) const noexcept {
    const std::size_t cap = mem_.size();
    return len <= cap && static_cast<std::size_t>(off) <= cap - len;
}

std::uint32_t PpmdModel::safe_add(std::uint32_t base, std::uint32_t delta) noexcept {
    constexpr std::uint32_t kMax = std::numeric_limits<std::uint32_t>::max();
    if (base > kMax - delta) {
        corrupt_ = true;
        return 0u;
    }
    return base + delta;
}

std::uint8_t PpmdModel::r8(std::uint32_t off) noexcept {
    if (corrupt_ || !check_range(off, 1u)) {
        corrupt_ = true;
        return 0u;
    }
    return mem_[static_cast<std::size_t>(off)];
}

std::uint16_t PpmdModel::r16(std::uint32_t off) noexcept {
    if (corrupt_ || !check_range(off, 2u)) {
        corrupt_ = true;
        return 0u;
    }
    return read_le16_u8(mem_.data() + static_cast<std::size_t>(off));
}

std::uint32_t PpmdModel::r32(std::uint32_t off) noexcept {
    if (corrupt_ || !check_range(off, 4u)) {
        corrupt_ = true;
        return 0u;
    }
    return read_le32_u8(mem_.data() + static_cast<std::size_t>(off));
}

void PpmdModel::w8(std::uint32_t off, std::uint8_t val) noexcept {
    if (corrupt_ || !check_range(off, 1u)) {
        corrupt_ = true;
        return;
    }
    mem_[static_cast<std::size_t>(off)] = val;
}

void PpmdModel::w16(std::uint32_t off, std::uint16_t val) noexcept {
    if (corrupt_ || !check_range(off, 2u)) {
        corrupt_ = true;
        return;
    }
    write_le16_u8(mem_.data() + static_cast<std::size_t>(off), val);
}

void PpmdModel::w32(std::uint32_t off, std::uint32_t val) noexcept {
    if (corrupt_ || !check_range(off, 4u)) {
        corrupt_ = true;
        return;
    }
    write_le32_u8(mem_.data() + static_cast<std::size_t>(off), val);
}

std::array<std::uint8_t, 6> PpmdModel::read_state(std::uint32_t s) noexcept {
    std::array<std::uint8_t, 6> out{};
    if (corrupt_ || !check_range(s, 6u)) {
        corrupt_ = true;
        return out;
    }
    std::memcpy(out.data(), mem_.data() + static_cast<std::size_t>(s), 6u);
    return out;
}

void PpmdModel::write_state(std::uint32_t s, const std::array<std::uint8_t, 6>& v) noexcept {
    if (corrupt_ || !check_range(s, 6u)) {
        corrupt_ = true;
        return;
    }
    std::memcpy(mem_.data() + static_cast<std::size_t>(s), v.data(), 6u);
}

void PpmdModel::copy_state(std::uint32_t dst, std::uint32_t src) noexcept {
    if (corrupt_ || !check_range(dst, 6u) || !check_range(src, 6u)) {
        corrupt_ = true;
        return;
    }
    std::memmove(mem_.data() + static_cast<std::size_t>(dst),
                 mem_.data() + static_cast<std::size_t>(src), 6u);
}

void PpmdModel::swap_states(std::uint32_t a, std::uint32_t b) noexcept {
    const auto x = read_state(a);
    const auto y = read_state(b);
    if (corrupt_) {
        return;
    }
    write_state(a, y);
    write_state(b, x);
}

// ---- sub-allocator ----

std::size_t PpmdModel::u2i(std::uint32_t nu) noexcept {
    if (nu == 0u || nu > 128u) {
        corrupt_ = true;
        return 0u;
    }
    return static_cast<std::size_t>(units2indx_[static_cast<std::size_t>(nu - 1u)]);
}

std::uint32_t PpmdModel::i2u(std::size_t idx) noexcept {
    if (idx >= kNumIndexes) {
        corrupt_ = true;
        return 0u;
    }
    return static_cast<std::uint32_t>(indx2units_[idx]);
}

void PpmdModel::insert_node(std::uint32_t node, std::size_t idx) noexcept {
    if (corrupt_ || idx >= kNumIndexes) {
        corrupt_ = true;
        return;
    }
    const std::uint32_t head = free_list_[idx];
    w32(node, head);
    free_list_[idx] = node;
}

std::uint32_t PpmdModel::remove_node(std::size_t idx) noexcept {
    if (corrupt_ || idx >= kNumIndexes) {
        corrupt_ = true;
        return 0u;
    }
    const std::uint32_t node = free_list_[idx];
    if (node == 0u) {
        corrupt_ = true;
        return 0u;
    }
    free_list_[idx] = r32(node);
    return node;
}

void PpmdModel::split_block(std::uint32_t ptr, std::size_t old_i, std::size_t new_i) noexcept {
    const std::uint32_t old_u = i2u(old_i);
    const std::uint32_t new_u = i2u(new_i);
    if (corrupt_ || old_u <= new_u) {
        corrupt_ = true;
        return;
    }
    const std::uint32_t nu = old_u - new_u;
    const std::uint32_t split_ptr = safe_add(ptr, u2b(new_u));
    std::size_t i = u2i(nu);
    if (corrupt_) {
        return;
    }
    if (i2u(i) != nu) {
        if (i == 0u) {
            corrupt_ = true;
            return;
        }
        --i;
        const std::uint32_t k = i2u(i);
        if (nu <= k || (nu - k - 1u) >= kNumIndexes) {
            corrupt_ = true;
            return;
        }
        insert_node(safe_add(split_ptr, u2b(k)), static_cast<std::size_t>(nu - k - 1u));
    }
    insert_node(split_ptr, i);
}

// Node layout while gluing: Stamp u16 @0 (0 = free), NU u16 @2, Next u32 @4, Prev u32 @8.
void PpmdModel::glue_free_blocks() noexcept {
    if (corrupt_) {
        return;
    }
    const std::uint32_t head = safe_add(align_, size_);
    if (corrupt_) {
        return;
    }
    const std::uint32_t max_steps = (size_ / kUnitSize) + 2u;
    std::uint32_t n = head;
    glue_count_ = 255u;

    for (std::size_t i = 0u; i < kNumIndexes; ++i) {
        const auto nu = static_cast<std::uint16_t>(i2u(i));
        std::uint32_t next = free_list_[i];
        free_list_[i] = 0u;
        std::uint32_t steps = 0u;
        while (next != 0u) {
            if (++steps > max_steps || corrupt_) {
                corrupt_ = true;
                return;
            }
            const std::uint32_t node = next;
            w32(safe_add(node, 4u), n);
            w32(safe_add(n, 8u), node);
            n = node;
            next = r32(node);
            w16(node, 0u);
            w16(safe_add(node, 2u), nu);
        }
    }

    w16(head, 1u);
    w32(safe_add(head, 4u), n);
    w32(safe_add(n, 8u), head);
    if (lo_unit_ != hi_unit_) {
        w16(lo_unit_, 1u);
    }
    if (corrupt_) {
        return;
    }

    // Glue physically adjacent free blocks.
    std::uint32_t steps = 0u;
    while (n != head) {
        if (++steps > max_steps || corrupt_) {
            corrupt_ = true;
            return;
        }
        const std::uint32_t node = n;
        std::uint32_t nu = static_cast<std::uint32_t>(r16(safe_add(node, 2u)));
        if (nu == 0u || corrupt_) {
            corrupt_ = true;
            return;
        }
        for (;;) {
            const std::uint32_t node2 = safe_add(node, nu * kUnitSize);
            if (corrupt_) {
                return;
            }
            const std::uint32_t stamp2 = static_cast<std::uint32_t>(r16(node2));
            const std::uint32_t nu2 = static_cast<std::uint32_t>(r16(safe_add(node2, 2u)));
            if (corrupt_) {
                return;
            }
            nu += nu2;
            if (stamp2 != 0u || nu >= 0x10000u) {
                break;
            }
            if (nu2 == 0u) {
                corrupt_ = true;
                return;
            }
            const std::uint32_t prev = r32(safe_add(node2, 8u));
            const std::uint32_t next = r32(safe_add(node2, 4u));
            w32(safe_add(prev, 4u), next);
            w32(safe_add(next, 8u), prev);
            w16(safe_add(node, 2u), static_cast<std::uint16_t>(nu));
            if (corrupt_) {
                return;
            }
        }
        n = r32(safe_add(node, 4u));
    }

    // Refill the free lists from glued runs.
    n = r32(safe_add(head, 4u));
    steps = 0u;
    while (n != head) {
        if (++steps > max_steps || corrupt_) {
            corrupt_ = true;
            return;
        }
        std::uint32_t node = n;
        const std::uint32_t next = r32(safe_add(node, 4u));
        std::uint32_t nu = static_cast<std::uint32_t>(r16(safe_add(node, 2u)));
        if (nu == 0u || corrupt_) {
            corrupt_ = true;
            return;
        }
        while (nu > 128u) {
            insert_node(node, kNumIndexes - 1u);
            nu -= 128u;
            node = safe_add(node, 128u * kUnitSize);
            if (corrupt_) {
                return;
            }
        }
        std::size_t i = u2i(nu);
        if (corrupt_) {
            return;
        }
        if (i2u(i) != nu) {
            if (i == 0u) {
                corrupt_ = true;
                return;
            }
            --i;
            const std::uint32_t k = i2u(i);
            if (nu <= k || (nu - k - 1u) >= kNumIndexes) {
                corrupt_ = true;
                return;
            }
            insert_node(safe_add(node, k * kUnitSize), static_cast<std::size_t>(nu - k - 1u));
        }
        insert_node(node, i);
        n = next;
    }
}

std::optional<std::uint32_t> PpmdModel::alloc_units_rare(std::size_t idx) noexcept {
    if (corrupt_ || idx >= kNumIndexes) {
        corrupt_ = true;
        return std::nullopt;
    }
    if (glue_count_ == 0u) {
        glue_free_blocks();
        if (corrupt_) {
            return std::nullopt;
        }
        if (free_list_[idx] != 0u) {
            const std::uint32_t n = remove_node(idx);
            if (corrupt_) {
                return std::nullopt;
            }
            return n;
        }
    }

    std::size_t i = idx;
    for (;;) {
        ++i;
        if (i == kNumIndexes) {
            const std::uint32_t bytes = u2b(i2u(idx));
            glue_count_ = static_cast<std::uint32_t>(glue_count_ - 1u);
            if (units_start_ > text_ && (units_start_ - text_) > bytes) {
                units_start_ -= bytes;
                return units_start_;
            }
            return std::nullopt;
        }
        if (free_list_[i] != 0u) {
            break;
        }
    }

    const std::uint32_t block = remove_node(i);
    if (corrupt_) {
        return std::nullopt;
    }
    split_block(block, i, idx);
    if (corrupt_) {
        return std::nullopt;
    }
    return block;
}

std::optional<std::uint32_t> PpmdModel::alloc_units(std::size_t idx) noexcept {
    if (corrupt_ || idx >= kNumIndexes) {
        corrupt_ = true;
        return std::nullopt;
    }
    if (free_list_[idx] != 0u) {
        const std::uint32_t n = remove_node(idx);
        if (corrupt_) {
            return std::nullopt;
        }
        return n;
    }
    const std::uint32_t bytes = u2b(i2u(idx));
    if (hi_unit_ >= lo_unit_ && bytes <= (hi_unit_ - lo_unit_)) {
        const std::uint32_t r = lo_unit_;
        lo_unit_ += bytes;
        return r;
    }
    return alloc_units_rare(idx);
}

void PpmdModel::copy_units(std::uint32_t dst, std::uint32_t src, std::uint32_t nu) noexcept {
    const std::size_t n = static_cast<std::size_t>(nu) * static_cast<std::size_t>(kUnitSize);
    if (corrupt_ || !check_range(dst, n) || !check_range(src, n)) {
        corrupt_ = true;
        return;
    }
    std::memmove(mem_.data() + static_cast<std::size_t>(dst),
                 mem_.data() + static_cast<std::size_t>(src), n);
}

std::uint32_t PpmdModel::shrink_units(std::uint32_t old_ptr, std::uint32_t old_nu, std::uint32_t new_nu) noexcept {
    const std::size_t i0 = u2i(old_nu);
    const std::size_t i1 = u2i(new_nu);
    if (corrupt_) {
        return old_ptr;
    }
    if (i0 == i1) {
        return old_ptr;
    }
    if (free_list_[i1] != 0u) {
        const std::uint32_t ptr = remove_node(i1);
        copy_units(ptr, old_ptr, new_nu);
        insert_node(old_ptr, i0);
        return ptr;
    }
    split_block(old_ptr, i0, i1);
    return old_ptr;
}

// ---- model ----

void PpmdModel::init_model(std::uint32_t size, std::uint32_t order) {
    if (size_ != size || mem_.empty()) {
        const std::uint32_t align = 4u - (size & 3u);
        // Reserve one spare sentinel unit past the pool (for gluing) plus 8 bytes of slack.
        const std::size_t total = static_cast<std::size_t>(align) +
                                  static_cast<std::size_t>(size) +
                                  static_cast<std::size_t>(kUnitSize) + 8u;
        mem_.assign(total, std::uint8_t{0});
        size_ = size;
        align_ = align;
    }
    max_order_ = order;
    corrupt_ = false;
    restart_model();
    ready_ = !corrupt_;
}

void PpmdModel::restart_model() noexcept {
    free_list_.fill(0u);
    text_ = align_;
    hi_unit_ = text_ + size_;
    units_start_ = hi_unit_ - ((size_ / 8u) / kUnitSize) * 7u * kUnitSize;
    lo_unit_ = units_start_;
    glue_count_ = 0u;
    order_fall_ = max_order_;
    init_rl_ = -static_cast<std::int32_t>(std::min<std::uint32_t>(max_order_, 12u)) - 1;
    run_length_ = init_rl_;
    prev_success_ = 0u;

    hi_unit_ -= kUnitSize;
    const std::uint32_t ctx = hi_unit_;
    min_context_ = ctx;
    max_context_ = ctx;
    w32(ctx + 8u, 0u); // suffix
    w16(ctx, 256u);
    w16(ctx + 2u, 257u);
    found_state_ = lo_unit_;
    w32(ctx + 4u, lo_unit_);

    for (std::uint32_t i = 0u; i < 256u; ++i) {
        const std::uint32_t s = lo_unit_ + i * 6u;
        w8(s, static_cast<std::uint8_t>(i));
        w8(s + 1u, 1u);
        w32(s + 2u, 0u);
    }
    lo_unit_ += u2b(128u);

    for (std::size_t i = 0u; i < 128u; ++i) {
        for (std::size_t k = 0u; k < 8u; ++k) {
            const auto val = static_cast<std::uint16_t>(
                kBinScale - static_cast<std::uint32_t>(kInitBinEsc[k]) / static_cast<std::uint32_t>(i + 2u));
            for (std::size_t m = 0u; m < 64u; m += 8u) {
                bin_summ_[i][k + m] = val;
            }
        }
    }

    for (std::size_t i = 0u; i < 25u; ++i) {
        const auto init_summ = static_cast<std::uint16_t>(
            (5u * static_cast<std::uint32_t>(i) + 10u) << (kPeriodBits - 4u));
        const See init_see{init_summ, static_cast<std::uint8_t>(kPeriodBits - 4u), 4u};
        for (std::size_t k = 0u; k < 16u; ++k) {
            see_[i][k] = init_see;
        }
    }
}

std::optional<std::uint32_t> PpmdModel::create_successors(bool skip) noexcept {
    std::uint32_t c = min_context_;
    const std::uint32_t up_branch = succ(found_state_);
    const std::uint8_t fsym = sym(found_state_);
    if (corrupt_) {
        return std::nullopt;
    }

    std::array<std::uint32_t, kMaxOrder> ps{};
    std::size_t num = 0u;
    if (!skip) {
        ps[num++] = found_state_;
    }

    while (suffix(c) != 0u) {
        c = suffix(c);
        const std::uint32_t c_ns = ns(c);
        if (corrupt_ || c_ns == 0u || c_ns > 256u) {
            corrupt_ = true;
            return std::nullopt;
        }
        std::uint32_t s = 0u;
        if (c_ns != 1u) {
            s = stats(c);
            bool found = false;
            for (std::uint32_t k = 0u; k < c_ns; ++k) {
                if (sym(s) == fsym) {
                    found = true;
                    break;
                }
                s = safe_add(s, 6u);
                if (corrupt_) {
                    return std::nullopt;
                }
            }
            if (!found || corrupt_) {
                corrupt_ = true;
                return std::nullopt;
            }
        } else {
            s = safe_add(c, 2u);
        }
        const std::uint32_t successor = succ(s);
        if (corrupt_) {
            return std::nullopt;
        }
        if (successor != up_branch) {
            c = successor;
            if (num == 0u) {
                return c;
            }
            break;
        }
        if (num >= kMaxOrder) {
            return std::nullopt;
        }
        ps[num++] = s;
    }

    if (up_branch < align_) {
        corrupt_ = true;
        return std::nullopt;
    }
    const std::uint8_t up_sym = r8(up_branch);
    const std::uint32_t up_succ = safe_add(up_branch, 1u);
    if (corrupt_) {
        return std::nullopt;
    }

    std::uint32_t up_freq = 0u;
    const std::uint32_t c_ns = ns(c);
    if (corrupt_ || c_ns == 0u || c_ns > 256u) {
        corrupt_ = true;
        return std::nullopt;
    }
    if (c_ns == 1u) {
        up_freq = freq(safe_add(c, 2u));
    } else {
        std::uint32_t s = stats(c);
        bool found = false;
        for (std::uint32_t k = 0u; k < c_ns; ++k) {
            if (sym(s) == up_sym) {
                found = true;
                break;
            }
            s = safe_add(s, 6u);
            if (corrupt_) {
                return std::nullopt;
            }
        }
        if (!found || corrupt_) {
            corrupt_ = true;
            return std::nullopt;
        }
        const std::uint32_t f_s = freq(s);
        const std::uint32_t summ_c = summ(c);
        if (corrupt_ || f_s == 0u || summ_c < c_ns + (f_s - 1u)) {
            corrupt_ = true;
            return std::nullopt;
        }
        const std::uint32_t cf = f_s - 1u;
        const std::uint32_t s0 = summ_c - c_ns - cf;
        if (2u * cf <= s0) {
            up_freq = 1u + ((5u * cf > s0) ? 1u : 0u);
        } else {
            const std::uint32_t denom = std::max<std::uint32_t>(2u * s0, 1u);
            up_freq = 1u + (2u * cf + 3u * s0 - 1u) / denom;
        }
    }
    if (corrupt_ || num == 0u) {
        corrupt_ = true;
        return std::nullopt;
    }

    for (;;) {
        std::uint32_t c1 = 0u;
        if (hi_unit_ != lo_unit_) {
            if (hi_unit_ < lo_unit_ + kUnitSize) {
                corrupt_ = true;
                return std::nullopt;
            }
            hi_unit_ -= kUnitSize;
            c1 = hi_unit_;
        } else if (free_list_[0] != 0u) {
            c1 = remove_node(0u);
        } else {
            const auto opt = alloc_units_rare(0u);
            if (!opt) {
                return std::nullopt;
            }
            c1 = *opt;
        }
        if (corrupt_) {
            return std::nullopt;
        }
        w16(c1, 1u);
        w8(safe_add(c1, 2u), up_sym);
        w8(safe_add(c1, 3u), static_cast<std::uint8_t>(up_freq));
        w32(safe_add(c1, 4u), up_succ);
        w32(safe_add(c1, 8u), c);
        if (corrupt_) {
            return std::nullopt;
        }
        --num;
        set_succ(ps[num], c1);
        c = c1;
        if (corrupt_) {
            return std::nullopt;
        }
        if (num == 0u) {
            break;
        }
    }
    return c;
}

void PpmdModel::update_model() noexcept {
    if (corrupt_) {
        return;
    }
    const std::uint32_t fs = found_state_;
    const std::uint8_t fsym = sym(fs);
    const std::uint32_t ffreq = freq(fs);
    std::uint32_t f_successor = succ(fs);
    const std::uint32_t mc_suf = suffix(min_context_);
    if (corrupt_) {
        return;
    }

    if (ffreq < kMaxFreq / 4u && mc_suf != 0u) {
        const std::uint32_t c = mc_suf;
        const std::uint32_t c_ns = ns(c);
        if (corrupt_ || c_ns == 0u || c_ns > 256u) {
            corrupt_ = true;
            return;
        }
        if (c_ns == 1u) {
            const std::uint32_t s = safe_add(c, 2u);
            const std::uint32_t f = freq(s);
            if (f < 32u) {
                set_freq(s, f + 1u);
            }
        } else {
            std::uint32_t s = stats(c);
            if (sym(s) != fsym) {
                bool found = false;
                for (std::uint32_t k = 1u; k < c_ns; ++k) {
                    s = safe_add(s, 6u);
                    if (sym(s) == fsym) {
                        found = true;
                        break;
                    }
                    if (corrupt_) {
                        return;
                    }
                }
                if (!found || corrupt_) {
                    corrupt_ = true;
                    return;
                }
                if (freq(s) >= freq(s - 6u)) {
                    swap_states(s, s - 6u);
                    s -= 6u;
                }
            }
            const std::uint32_t f = freq(s);
            if (f < kMaxFreq - 9u) {
                set_freq(s, f + 2u);
                w16(safe_add(c, 2u), static_cast<std::uint16_t>(summ(c) + 2u));
            }
        }
        if (corrupt_) {
            return;
        }
    }

    if (order_fall_ == 0u) {
        const auto c_opt = create_successors(true);
        if (corrupt_) {
            return;
        }
        if (!c_opt) {
            restart_model();
            return;
        }
        min_context_ = *c_opt;
        max_context_ = *c_opt;
        set_succ(found_state_, *c_opt);
        return;
    }

    w8(text_, fsym);
    ++text_;
    std::uint32_t successor = text_;
    if (corrupt_) {
        return;
    }
    if (text_ >= units_start_) {
        restart_model();
        return;
    }

    if (f_successor != 0u) {
        if (f_successor <= successor) {
            const auto cs_opt = create_successors(false);
            if (corrupt_) {
                return;
            }
            if (!cs_opt) {
                restart_model();
                return;
            }
            f_successor = *cs_opt;
        }
        --order_fall_;
        if (order_fall_ == 0u) {
            successor = f_successor;
            if (max_context_ != min_context_) {
                --text_;
            }
        }
    } else {
        set_succ(found_state_, successor);
        f_successor = min_context_;
    }

    const std::uint32_t ns_mc = ns(min_context_);
    const std::uint32_t summ_mc = summ(min_context_);
    const std::uint32_t ffreq_now = freq(found_state_);
    if (corrupt_ || ffreq_now == 0u || summ_mc < ns_mc + (ffreq_now - 1u)) {
        corrupt_ = true;
        return;
    }
    const std::uint32_t s0 = summ_mc - ns_mc - (ffreq_now - 1u);

    std::uint32_t c = max_context_;
    std::uint32_t steps = 0u;
    while (c != min_context_) {
        if (c == 0u || ++steps > kMaxOrder + 2u || corrupt_) {
            corrupt_ = true;
            return;
        }
        const std::uint32_t ns1 = ns(c);
        if (corrupt_ || ns1 == 0u || ns1 >= 256u) {
            corrupt_ = true;
            return;
        }
        if (ns1 != 1u) {
            if ((ns1 & 1u) == 0u) {
                const std::uint32_t old_nu = ns1 >> 1u;
                const std::size_t i = u2i(old_nu);
                const std::size_t i_next = u2i(old_nu + 1u);
                if (corrupt_) {
                    return;
                }
                if (i != i_next) {
                    if (i + 1u >= kNumIndexes) {
                        corrupt_ = true;
                        return;
                    }
                    const auto ptr_opt = alloc_units(i + 1u);
                    if (corrupt_) {
                        return;
                    }
                    if (!ptr_opt) {
                        restart_model();
                        return;
                    }
                    const std::uint32_t old_stats = stats(c);
                    copy_units(*ptr_opt, old_stats, old_nu);
                    insert_node(old_stats, i);
                    w32(safe_add(c, 4u), *ptr_opt);
                }
            }
            const std::uint32_t sf = summ(c);
            const std::uint32_t add =
                ((2u * ns1 < ns_mc) ? 1u : 0u) +
                ((4u * ns1 <= ns_mc && sf <= 8u * ns1) ? 2u : 0u);
            w16(safe_add(c, 2u), static_cast<std::uint16_t>(sf + add));
        } else {
            const auto s_opt = alloc_units(0u);
            if (corrupt_) {
                return;
            }
            if (!s_opt) {
                restart_model();
                return;
            }
            copy_state(*s_opt, safe_add(c, 2u));
            w32(safe_add(c, 4u), *s_opt);
            const std::uint32_t f = freq(*s_opt);
            const std::uint32_t nf = (f < kMaxFreq / 4u - 1u) ? (f << 1u) : (kMaxFreq - 4u);
            set_freq(*s_opt, nf);
            w16(safe_add(c, 2u),
                static_cast<std::uint16_t>(nf + init_esc_ + ((ns_mc > 3u) ? 1u : 0u)));
        }
        const std::uint32_t sfq = summ(c);
        std::uint32_t cf = 2u * ffreq_now * (sfq + 6u);
        const std::uint32_t sf = s0 + sfq;
        if (cf < 6u * sf) {
            cf = 1u + ((cf > sf) ? 1u : 0u) + ((cf >= 4u * sf) ? 1u : 0u);
            w16(safe_add(c, 2u), static_cast<std::uint16_t>(sfq + 3u));
        } else {
            cf = 4u + ((cf >= 9u * sf) ? 1u : 0u) + ((cf >= 12u * sf) ? 1u : 0u) +
                 ((cf >= 15u * sf) ? 1u : 0u);
            w16(safe_add(c, 2u), static_cast<std::uint16_t>(sfq + cf));
        }
        const std::uint32_t s = safe_add(stats(c), ns1 * 6u);
        set_succ(s, successor);
        w8(s, fsym);
        set_freq(s, cf);
        w16(c, static_cast<std::uint16_t>(ns1 + 1u));
        c = suffix(c);
    }

    max_context_ = f_successor;
    min_context_ = f_successor;
}

void PpmdModel::rescale() noexcept {
    if (corrupt_) {
        return;
    }
    const std::uint32_t mc = min_context_;
    const std::uint32_t num_stats = ns(mc);
    const std::uint32_t stats_ptr = stats(mc);
    std::uint32_t s = found_state_;
    if (corrupt_ || num_stats < 2u || num_stats > 256u ||
        s < stats_ptr || ((s - stats_ptr) % 6u) != 0u ||
        (s - stats_ptr) >= num_stats * 6u) {
        corrupt_ = true;
        return;
    }

    if (s != stats_ptr) {
        const auto tmp = read_state(s);
        while (s != stats_ptr) {
            copy_state(s, s - 6u);
            s -= 6u;
        }
        write_state(s, tmp);
    }

    const std::uint32_t summ_mc = summ(mc);
    const std::uint32_t f0 = freq(s);
    if (corrupt_ || summ_mc < f0) {
        corrupt_ = true;
        return;
    }
    std::uint32_t esc_freq = summ_mc - f0;
    const std::uint32_t adder = (order_fall_ != 0u) ? 1u : 0u;
    const std::uint32_t f_new0 = (f0 + 4u + adder) >> 1u;
    set_freq(s, f_new0);
    std::uint32_t sum_freq = f_new0;

    for (std::uint32_t rem = num_stats - 1u; rem > 0u; --rem) {
        s = safe_add(s, 6u);
        const std::uint32_t fi = freq(s);
        if (corrupt_ || esc_freq < fi) {
            corrupt_ = true;
            return;
        }
        esc_freq -= fi;
        const std::uint32_t fn = (fi + adder) >> 1u;
        set_freq(s, fn);
        sum_freq += fn;
        if (fn > freq(s - 6u)) {
            const auto tmp = read_state(s);
            std::uint32_t s1 = s;
            do {
                copy_state(s1, s1 - 6u);
                s1 -= 6u;
            } while (s1 != stats_ptr && static_cast<std::uint32_t>(tmp[1]) > freq(s1 - 6u));
            write_state(s1, tmp);
        }
        if (corrupt_) {
            return;
        }
    }

    if (freq(s) == 0u) {
        std::uint32_t zero_count = 0u;
        do {
            if (s <= stats_ptr) {
                corrupt_ = true;
                return;
            }
            ++zero_count;
            s -= 6u;
        } while (freq(s) == 0u);
        esc_freq += zero_count;
        const std::uint32_t new_ns = num_stats - zero_count;
        w16(mc, static_cast<std::uint16_t>(new_ns));
        if (new_ns == 1u) {
            auto tmp = read_state(stats_ptr);
            std::uint32_t t = static_cast<std::uint32_t>(tmp[1]);
            do {
                t -= (t >> 1u);
                esc_freq >>= 1u;
            } while (esc_freq > 1u);
            tmp[1] = static_cast<std::uint8_t>(t);
            const std::size_t idx = u2i((num_stats + 1u) >> 1u);
            insert_node(stats_ptr, idx);
            found_state_ = safe_add(mc, 2u);
            write_state(found_state_, tmp);
            return;
        }
        const std::uint32_t n0 = (num_stats + 1u) >> 1u;
        const std::uint32_t n1 = (new_ns + 1u) >> 1u;
        if (n0 != n1) {
            const std::uint32_t new_stats = shrink_units(stats_ptr, n0, n1);
            w32(safe_add(mc, 4u), new_stats);
        }
    }

    w16(safe_add(mc, 2u), static_cast<std::uint16_t>(sum_freq + esc_freq - (esc_freq >> 1u)));
    found_state_ = stats(mc);
}

PpmdModel::EscFreqResult PpmdModel::make_esc_freq(std::uint32_t num_masked) noexcept {
    const std::uint32_t mc = min_context_;
    const std::uint32_t ns_mc = ns(mc);
    if (corrupt_ || ns_mc == 0u || ns_mc > 256u) {
        corrupt_ = true;
        return {};
    }
    if (ns_mc != 256u) {
        if (ns_mc <= num_masked) {
            corrupt_ = true;
            return {};
        }
        const std::uint32_t suf = suffix(mc);
        if (suf == 0u || corrupt_) {
            corrupt_ = true;
            return {};
        }
        const std::uint32_t non_masked = ns_mc - num_masked;
        const std::uint32_t suffix_ns = ns(suf);
        const std::uint32_t summ_mc = summ(mc);
        if (corrupt_) {
            return {};
        }
        const std::size_t col =
            static_cast<std::size_t>(non_masked < static_cast<std::uint32_t>(suffix_ns - ns_mc) ? 1u : 0u) +
            static_cast<std::size_t>(summ_mc < 11u * ns_mc ? 2u : 0u) +
            static_cast<std::size_t>(num_masked > non_masked ? 4u : 0u) +
            static_cast<std::size_t>(hi_bits_flag_);
        const std::size_t row = static_cast<std::size_t>(ns2indx_[static_cast<std::size_t>(non_masked - 1u)]);
        if (row >= 25u || col >= 16u) {
            corrupt_ = true;
            return {};
        }
        See& see = see_[row][col];
        const std::uint32_t r = static_cast<std::uint32_t>(see.summ >> see.shift);
        see.summ = static_cast<std::uint16_t>(see.summ - static_cast<std::uint16_t>(r));
        return EscFreqResult{SeeRef{true, row, col}, r + ((r == 0u) ? 1u : 0u)};
    }
    return EscFreqResult{SeeRef{}, 1u};
}

void PpmdModel::next_context() noexcept {
    const std::uint32_t c = succ(found_state_);
    if (corrupt_) {
        return;
    }
    if (order_fall_ == 0u && c > text_) {
        min_context_ = c;
        max_context_ = c;
    } else {
        update_model();
    }
}

void PpmdModel::update1() noexcept {
    std::uint32_t s = found_state_;
    set_freq(s, freq(s) + 4u);
    const std::uint32_t mc = min_context_;
    w16(safe_add(mc, 2u), static_cast<std::uint16_t>(summ(mc) + 4u));
    if (corrupt_) {
        return;
    }
    if (freq(s) > freq(s - 6u)) {
        swap_states(s, s - 6u);
        s -= 6u;
        found_state_ = s;
        if (freq(s) > kMaxFreq) {
            rescale();
        }
    }
    next_context();
}

void PpmdModel::update1_0() noexcept {
    const std::uint32_t s = found_state_;
    const std::uint32_t mc = min_context_;
    const std::uint32_t f_s = freq(s);
    const std::uint32_t summ_mc = summ(mc);
    if (corrupt_) {
        return;
    }
    prev_success_ = (2u * f_s > summ_mc) ? 1u : 0u;
    run_length_ += static_cast<std::int32_t>(prev_success_);
    w16(safe_add(mc, 2u), static_cast<std::uint16_t>(summ_mc + 4u));
    const std::uint32_t f = f_s + 4u;
    set_freq(s, f);
    if (f > kMaxFreq) {
        rescale();
    }
    next_context();
}

void PpmdModel::update_bin() noexcept {
    const std::uint32_t s = found_state_;
    const std::uint32_t f = freq(s);
    set_freq(s, f + ((f < 128u) ? 1u : 0u));
    prev_success_ = 1u;
    ++run_length_;
    next_context();
}

void PpmdModel::update2() noexcept {
    const std::uint32_t s = found_state_;
    const std::uint32_t mc = min_context_;
    const std::uint32_t summ_mc = summ(mc);
    const std::uint32_t f = freq(s) + 4u;
    w16(safe_add(mc, 2u), static_cast<std::uint16_t>(summ_mc + 4u));
    set_freq(s, f);
    if (f > kMaxFreq) {
        rescale();
    }
    run_length_ = init_rl_;
    update_model();
}

// ---- carry-less range decoder ----

VoidResult PpmdModel::range_init(Rar4BitInput& inp) {
    code_ = 0u;
    low_ = 0u;
    range_ = 0xFFFFFFFFu;
    for (int i = 0; i < 4; ++i) {
        auto b = inp.byte();
        if (!b) {
            return std::unexpected(b.error());
        }
        code_ = (code_ << 8u) | static_cast<std::uint32_t>(*b);
    }
    if (inp.overrun()) {
        return std::unexpected(corrupt("PPMd range coder header truncated"));
    }
    if (code_ == 0xFFFFFFFFu) {
        return std::unexpected(corrupt("invalid PPMd range code"));
    }
    return {};
}

Result<std::uint32_t> PpmdModel::threshold(std::uint32_t total) {
    if (total == 0u) {
        return std::unexpected(corrupt("PPMd zero range total"));
    }
    range_ /= total;
    if (range_ == 0u) {
        return std::unexpected(corrupt("PPMd range underflow"));
    }
    return static_cast<std::uint32_t>(code_ - low_) / range_;
}

void PpmdModel::rc_decode(std::uint32_t start, std::uint32_t size) noexcept {
    low_ = static_cast<std::uint32_t>(low_ + start * range_);
    range_ = static_cast<std::uint32_t>(range_ * size);
}

VoidResult PpmdModel::normalize(Rar4BitInput& inp) {
    for (;;) {
        if (range_ == 0u) {
            corrupt_ = true;
            return std::unexpected(corrupt("PPMd range underflow"));
        }
        if ((low_ ^ static_cast<std::uint32_t>(low_ + range_)) >= kTop) {
            if (range_ >= kBot) {
                return {};
            }
            range_ = static_cast<std::uint32_t>(0u - low_) & (kBot - 1u);
        }
        auto b = inp.byte();
        if (!b) {
            return std::unexpected(b.error());
        }
        code_ = (code_ << 8u) | static_cast<std::uint32_t>(*b);
        range_ <<= 8u;
        low_ <<= 8u;
    }
}

// ---- public API ----

Result<std::uint8_t> PpmdModel::init(Rar4BitInput& inp, std::size_t max_memory_bytes) {
    memory_limit_exceeded_ = false;
    auto flags_r = inp.byte();
    if (!flags_r) {
        return std::unexpected(flags_r.error());
    }
    const std::uint8_t flags = *flags_r;
    const bool reset = (flags & 0x20u) != 0u;

    std::uint8_t max_mb = 0u;
    if (reset) {
        auto mb_r = inp.byte();
        if (!mb_r) {
            return std::unexpected(mb_r.error());
        }
        max_mb = *mb_r;
    }

    std::uint8_t new_esc = esc_char_;
    if ((flags & 0x40u) != 0u) {
        auto esc_r = inp.byte();
        if (!esc_r) {
            return std::unexpected(esc_r.error());
        }
        new_esc = *esc_r;
    }

    if (inp.overrun()) {
        return std::unexpected(corrupt("PPMd block header truncated"));
    }

    std::uint32_t order = 0u;
    std::size_t mem_bytes = 0u;
    if (reset) {
        order = static_cast<std::uint32_t>(flags & 0x1Fu) + 1u;
        if (order > 16u) {
            order = 16u + (order - 16u) * 3u;
        }
        if (order < 2u || order > kMaxOrder) {
            return std::unexpected(corrupt("invalid PPMd order"));
        }
        mem_bytes = (static_cast<std::size_t>(max_mb) + 1u) << 20u;
        if (mem_bytes > kMaxMemoryBytes) {
            return std::unexpected(corrupt("PPMd memory size exceeds format limit"));
        }
        if (mem_bytes > max_memory_bytes) {
            memory_limit_exceeded_ = true;
            return std::unexpected(make_error(ErrorCode::LimitExceeded, "PPMd memory limit exceeded"));
        }
    } else if (!ready_ || corrupt_) {
        return std::unexpected(corrupt("PPMd block without initialized model"));
    }

    if (auto r = range_init(inp); !r) {
        return std::unexpected(r.error());
    }

    if (reset) {
        init_model(static_cast<std::uint32_t>(mem_bytes), order);
        if (corrupt_ || !ready_) {
            return std::unexpected(corrupt("PPMd model initialization failed"));
        }
    }

    esc_char_ = new_esc;
    return esc_char_;
}

Result<std::uint8_t> PpmdModel::decode_byte(Rar4BitInput& inp) {
    if (!ready_ || corrupt_) {
        return std::unexpected(corrupt("PPMd model not ready"));
    }

    const std::uint32_t mc = min_context_;
    const std::uint32_t ns_mc = ns(mc);
    if (corrupt_ || ns_mc == 0u || ns_mc > 256u) {
        corrupt_ = true;
        return std::unexpected(corrupt("invalid PPMd context state count"));
    }

    if (ns_mc != 1u) {
        const std::uint32_t s_base = stats(mc);
        const std::uint32_t summ_mc = summ(mc);
        if (corrupt_ || !check_range(s_base, static_cast<std::size_t>(ns_mc) * 6u)) {
            corrupt_ = true;
            return std::unexpected(corrupt("PPMd stats array out of bounds"));
        }
        auto count_r = threshold(summ_mc);
        if (!count_r) {
            return std::unexpected(count_r.error());
        }
        const std::uint32_t count = *count_r;
        const std::uint8_t* const base = mem_.data() + static_cast<std::size_t>(s_base);
        std::uint32_t hi = static_cast<std::uint32_t>(base[1]);
        if (count < hi) {
            rc_decode(0u, hi);
            found_state_ = s_base;
            const std::uint8_t decoded = base[0];
            update1_0();
            if (corrupt_) {
                return std::unexpected(corrupt("PPMd model corrupted during update"));
            }
            if (auto r = normalize(inp); !r) {
                return std::unexpected(r.error());
            }
            if (inp.overrun()) {
                return std::unexpected(corrupt("PPMd input overrun"));
            }
            return decoded;
        }

        prev_success_ = 0u;
        for (std::uint32_t k = 1u; k < ns_mc; ++k) {
            const std::uint32_t f = static_cast<std::uint32_t>(base[static_cast<std::size_t>(k) * 6u + 1u]);
            hi += f;
            if (hi > count) {
                const std::uint32_t s = s_base + k * 6u;
                rc_decode(hi - f, f);
                found_state_ = s;
                const std::uint8_t decoded = base[static_cast<std::size_t>(k) * 6u];
                update1();
                if (corrupt_) {
                    return std::unexpected(corrupt("PPMd model corrupted during update"));
                }
                if (auto r = normalize(inp); !r) {
                    return std::unexpected(r.error());
                }
                if (inp.overrun()) {
                    return std::unexpected(corrupt("PPMd input overrun"));
                }
                return decoded;
            }
        }

        if (count >= summ_mc) {
            return std::unexpected(corrupt("PPMd symbol count out of range"));
        }
        const std::uint8_t fs_sym = sym(found_state_);
        if (corrupt_) {
            return std::unexpected(corrupt("PPMd found state out of bounds"));
        }
        hi_bits_flag_ = static_cast<std::uint32_t>(hb2flag_[fs_sym]);
        rc_decode(hi, summ_mc - hi);

        std::array<std::uint8_t, 256> mask{};
        mask.fill(0xFFu);
        for (std::uint32_t k = 0u; k < ns_mc; ++k) {
            mask[base[static_cast<std::size_t>(k) * 6u]] = 0u;
        }
        return decode_escaped(inp, mask);
    }

    const std::uint32_t one = safe_add(mc, 2u);
    const std::uint32_t suf = suffix(mc);
    const std::uint32_t suf_ns = (suf != 0u) ? ns(suf) : 0u;
    const std::uint8_t fs_sym = sym(found_state_);
    const std::uint8_t one_sym = sym(one);
    const std::uint32_t one_freq = freq(one);
    if (corrupt_ || suf == 0u || suf_ns == 0u || suf_ns > 256u ||
        one_freq == 0u || one_freq > 128u) {
        corrupt_ = true;
        return std::unexpected(corrupt("invalid PPMd binary context"));
    }

    hi_bits_flag_ = static_cast<std::uint32_t>(hb2flag_[fs_sym]);
    const std::uint32_t rl_bit = (static_cast<std::uint32_t>(run_length_) >> 26u) & 0x20u;
    const std::size_t idx2 =
        static_cast<std::size_t>(prev_success_) +
        static_cast<std::size_t>(ns2bsindx_[static_cast<std::size_t>(suf_ns - 1u)]) +
        static_cast<std::size_t>(hi_bits_flag_) +
        static_cast<std::size_t>(2u * hb2flag_[one_sym]) +
        static_cast<std::size_t>(rl_bit);
    const std::size_t idx1 = static_cast<std::size_t>(one_freq - 1u);
    if (idx1 >= 128u || idx2 >= 64u) {
        corrupt_ = true;
        return std::unexpected(corrupt("PPMd bin_summ index out of range"));
    }

    const std::uint32_t prob = static_cast<std::uint32_t>(bin_summ_[idx1][idx2]);
    const std::uint32_t size0 = static_cast<std::uint32_t>((range_ >> 14u) * prob);
    const std::uint32_t mean = (prob + (1u << (kPeriodBits - 2u))) >> kPeriodBits;
    if (static_cast<std::uint32_t>(code_ - low_) < size0) {
        range_ = size0;
        bin_summ_[idx1][idx2] = static_cast<std::uint16_t>(prob + (1u << kIntBits) - mean);
        found_state_ = one;
        update_bin();
        if (corrupt_) {
            return std::unexpected(corrupt("PPMd model corrupted during binary update"));
        }
        if (auto r = normalize(inp); !r) {
            return std::unexpected(r.error());
        }
        if (inp.overrun()) {
            return std::unexpected(corrupt("PPMd input overrun"));
        }
        return one_sym;
    }

    low_ = static_cast<std::uint32_t>(low_ + size0);
    range_ = static_cast<std::uint32_t>((range_ & ~(kBinScale - 1u)) - size0);
    const std::uint32_t np = prob - mean;
    const std::uint32_t exp_idx = np >> 10u;
    if (exp_idx >= kExpEscape.size()) {
        corrupt_ = true;
        return std::unexpected(corrupt("PPMd binary escape probability out of range"));
    }
    bin_summ_[idx1][idx2] = static_cast<std::uint16_t>(np);
    init_esc_ = static_cast<std::uint32_t>(kExpEscape[exp_idx]);
    std::array<std::uint8_t, 256> mask{};
    mask.fill(0xFFu);
    mask[one_sym] = 0u;
    prev_success_ = 0u;
    return decode_escaped(inp, mask);
}

Result<std::uint8_t> PpmdModel::decode_escaped(
    Rar4BitInput& inp,
    std::array<std::uint8_t, 256>& mask) {
    std::array<std::uint32_t, 256> ps{};
    std::uint32_t outer_steps = 0u;

    for (;;) {
        if (++outer_steps > 257u || corrupt_) {
            corrupt_ = true;
            return std::unexpected(corrupt("PPMd escape loop exceeded bound"));
        }
        if (auto r = normalize(inp); !r) {
            return std::unexpected(r.error());
        }
        const std::uint32_t num_masked = ns(min_context_);
        if (corrupt_ || num_masked == 0u || num_masked > 256u) {
            corrupt_ = true;
            return std::unexpected(corrupt("invalid PPMd masked count"));
        }

        std::uint32_t climb_steps = 0u;
        for (;;) {
            if (++climb_steps > kMaxOrder + 2u) {
                corrupt_ = true;
                return std::unexpected(corrupt("PPMd suffix chain loop exceeded bound"));
            }
            ++order_fall_;
            const std::uint32_t suf = suffix(min_context_);
            if (corrupt_) {
                return std::unexpected(corrupt("PPMd suffix out of bounds"));
            }
            if (suf == 0u) {
                return std::unexpected(corrupt("PPMd end of context chain"));
            }
            min_context_ = suf;
            const std::uint32_t suf_ns = ns(suf);
            if (corrupt_) {
                return std::unexpected(corrupt("PPMd suffix context out of bounds"));
            }
            if (suf_ns != num_masked) {
                break;
            }
        }

        const std::uint32_t mc = min_context_;
        const std::uint32_t ns_mc = ns(mc);
        if (corrupt_ || ns_mc <= num_masked || ns_mc > 256u) {
            corrupt_ = true;
            return std::unexpected(corrupt("invalid PPMd escape context size"));
        }
        const std::size_t num = static_cast<std::size_t>(ns_mc - num_masked);
        const std::uint32_t s_base = stats(mc);
        if (corrupt_ || !check_range(s_base, static_cast<std::size_t>(ns_mc) * 6u)) {
            corrupt_ = true;
            return std::unexpected(corrupt("PPMd escape stats out of bounds"));
        }

        std::uint32_t hi = 0u;
        std::size_t live = 0u;
        const std::uint8_t* const base = mem_.data() + static_cast<std::size_t>(s_base);
        for (std::uint32_t k = 0u; k < ns_mc && live < num; ++k) {
            const std::size_t off = static_cast<std::size_t>(k) * 6u;
            if (mask[base[off]] != 0u) {
                hi += static_cast<std::uint32_t>(base[off + 1u]);
                ps[live++] = s_base + static_cast<std::uint32_t>(off);
            }
        }
        if (live != num) {
            corrupt_ = true;
            return std::unexpected(corrupt("PPMd escape symbol mask mismatch"));
        }

        const EscFreqResult esc_res = make_esc_freq(num_masked);
        if (corrupt_) {
            return std::unexpected(corrupt("PPMd SEE escape estimation corrupted"));
        }
        const std::uint32_t freq_sum = esc_res.freq + hi;
        auto count_r = threshold(freq_sum);
        if (!count_r) {
            return std::unexpected(count_r.error());
        }
        const std::uint32_t count = *count_r;
        if (count < hi) {
            std::uint32_t acc = 0u;
            std::size_t k = 0u;
            while (k < num) {
                acc += freq(ps[k]);
                if (acc > count) {
                    break;
                }
                ++k;
            }
            if (k >= num || corrupt_) {
                corrupt_ = true;
                return std::unexpected(corrupt("PPMd escape symbol lookup failed"));
            }
            const std::uint32_t s = ps[k];
            const std::uint32_t f = freq(s);
            rc_decode(acc - f, f);
            if (esc_res.see.valid) {
                See& e = see_[esc_res.see.row][esc_res.see.col];
                if (static_cast<std::uint32_t>(e.shift) < kPeriodBits) {
                    e.count = static_cast<std::uint8_t>(e.count - 1u);
                    if (e.count == 0u) {
                        e.summ = static_cast<std::uint16_t>(static_cast<std::uint32_t>(e.summ) << 1u);
                        e.count = static_cast<std::uint8_t>(3u << e.shift);
                        e.shift = static_cast<std::uint8_t>(e.shift + 1u);
                    }
                }
            }
            found_state_ = s;
            const std::uint8_t decoded = sym(s);
            update2();
            if (corrupt_) {
                return std::unexpected(corrupt("PPMd model corrupted during escape update"));
            }
            if (auto r = normalize(inp); !r) {
                return std::unexpected(r.error());
            }
            if (inp.overrun()) {
                return std::unexpected(corrupt("PPMd input overrun"));
            }
            return decoded;
        }

        if (count >= freq_sum) {
            return std::unexpected(corrupt("PPMd escape count out of range"));
        }
        rc_decode(hi, freq_sum - hi);
        if (esc_res.see.valid) {
            See& e = see_[esc_res.see.row][esc_res.see.col];
            e.summ = static_cast<std::uint16_t>(
                static_cast<std::uint32_t>(e.summ) + static_cast<std::uint32_t>(freq_sum));
        }
        for (std::size_t j = 0u; j < num; ++j) {
            mask[sym(ps[j])] = 0u;
        }
    }
}

} // namespace unrarun::detail::rar4

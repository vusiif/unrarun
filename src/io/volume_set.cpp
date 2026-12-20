// SPDX-License-Identifier: GPL-3.0-or-later
#include "io/volume_set.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <string_view>

namespace unrarun::detail {

namespace {

std::string to_ascii_lower(std::string_view s) {
    std::string out(s.size(), '\0');
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    }
    return out;
}

bool all_ascii_digits(std::string_view s) {
    if (s.empty()) {
        return false;
    }
    return std::all_of(s.begin(), s.end(), [](char ch) {
        return ch >= '0' && ch <= '9';
    });
}

std::optional<std::size_t> parse_uint(std::string_view s) {
    if (!all_ascii_digits(s)) {
        return std::nullopt;
    }
    std::size_t v = 0;
    for (char ch : s) {
        const std::size_t d = static_cast<std::size_t>(ch - '0');
        if (v > (std::numeric_limits<std::size_t>::max() - d) / 10u) {
            return std::nullopt;
        }
        v = v * 10u + d;
    }
    return v;
}

} // namespace

Result<SignatureMatch> scan_rar_signature(
    SeekableStream& stream,
    bool allow_sfx,
    std::size_t max_scan_bytes) {
    if (auto s = stream.seek(0); !s) {
        return std::unexpected(s.error());
    }
    auto total_size_res = stream.size();
    if (!total_size_res) {
        return std::unexpected(total_size_res.error());
    }
    const std::uint64_t total_size = *total_size_res;
    if (total_size < 4u) {
        return std::unexpected(make_error(ErrorCode::NotRarArchive, "input smaller than RAR signature"));
    }

    constexpr std::array<std::byte, 4> kRar13Signature = {
        std::byte{0x52}, std::byte{0x45}, std::byte{0x7E}, std::byte{0x5E},
    };
    if (total_size < kRar4Signature.size()) {
        std::array<std::byte, 4> head{};
        auto r = stream.read(head);
        if (r && *r == 4u && std::memcmp(head.data(), kRar13Signature.data(), 4u) == 0) {
            return std::unexpected(make_error(
                ErrorCode::UnsupportedFormat, "RAR 1.3/1.4 (RE~^) legacy archives are unsupported"));
        }
        return std::unexpected(make_error(ErrorCode::NotRarArchive, "input smaller than RAR signature"));
    }

    std::uint64_t scan_limit_u64 = 0;
    if (allow_sfx) {
        const std::uint64_t max_u64 = static_cast<std::uint64_t>(max_scan_bytes);
        const std::uint64_t sig_u64 = static_cast<std::uint64_t>(kRar5Signature.size());
        const std::uint64_t with_sig =
            (max_u64 > std::numeric_limits<std::uint64_t>::max() - sig_u64)
                ? std::numeric_limits<std::uint64_t>::max()
                : (max_u64 + sig_u64);
        scan_limit_u64 = std::min<std::uint64_t>(total_size, with_sig);
    } else {
        scan_limit_u64 = std::min<std::uint64_t>(total_size, kRar5Signature.size());
    }
    const std::size_t scan_limit = static_cast<std::size_t>(
        std::min<std::uint64_t>(scan_limit_u64, std::numeric_limits<std::size_t>::max()));

    constexpr std::size_t kChunk = 16384;
    std::vector<std::byte> buf;
    buf.resize(std::min(scan_limit, kChunk) + kRar5Signature.size());

    std::uint64_t file_offset = 0;
    std::size_t carry = 0;
    std::size_t scanned = 0;
    bool starts_with_rar13 = false;

    while (scanned < scan_limit) {
        const std::size_t to_read = std::min(kChunk, scan_limit - scanned);
        auto got_res = stream.read(std::span<std::byte>(buf.data() + carry, to_read));
        if (!got_res) {
            return std::unexpected(got_res.error());
        }
        if (*got_res == 0) {
            break;
        }
        const std::size_t valid = carry + *got_res;
        if (file_offset == 0 && scanned == 0 && valid >= kRar13Signature.size() &&
            std::memcmp(buf.data(), kRar13Signature.data(), kRar13Signature.size()) == 0) {
            starts_with_rar13 = true;
        }
        const std::size_t max_i = allow_sfx ? valid : std::size_t{1};

        for (std::size_t i = 0; i < max_i; ++i) {
            const std::uint64_t match_offset = file_offset + i;
            if (allow_sfx && match_offset > static_cast<std::uint64_t>(max_scan_bytes)) {
                break;
            }
            if (i + kRar5Signature.size() <= valid &&
                std::memcmp(buf.data() + i, kRar5Signature.data(), kRar5Signature.size()) == 0) {
                return SignatureMatch{DetectedFormat::Rar5, match_offset};
            }
            if (i + kRar4Signature.size() <= valid &&
                std::memcmp(buf.data() + i, kRar4Signature.data(), kRar4Signature.size()) == 0) {
                // Ensure this isn't a RAR5 signature cut off at chunk boundary; if allow_sfx and
                // i + 8 > valid, wait for next chunk before concluding RAR4.
                if (i + kRar5Signature.size() <= valid || scanned + *got_res >= scan_limit) {
                    return SignatureMatch{DetectedFormat::Rar4, match_offset};
                }
            }
        }

        if (!allow_sfx) {
            break;
        }

        scanned += *got_res;
        const std::size_t keep = std::min<std::size_t>(valid, kRar5Signature.size() - 1);
        std::memmove(buf.data(), buf.data() + (valid - keep), keep);
        file_offset += (valid - keep);
        carry = keep;
    }

    if (starts_with_rar13) {
        return std::unexpected(make_error(
            ErrorCode::UnsupportedFormat, "RAR 1.3/1.4 (RE~^) legacy archives are unsupported"));
    }
    return std::unexpected(make_error(ErrorCode::NotRarArchive, "RAR signature not found"));
}

std::optional<std::pair<VolumeNaming, std::size_t>> VolumeNaming::parse(
    const std::filesystem::path& path) {
    const auto dir = path.parent_path();
    const auto u8name = path.filename().u8string();
    const std::string name(reinterpret_cast<const char*>(u8name.data()), u8name.size());
    if (name.empty()) {
        return std::nullopt;
    }

    const std::string lower = to_ascii_lower(name);
    if (lower.size() >= 4 && lower.ends_with(".rar")) {
        const std::string stem = name.substr(0, name.size() - 4);
        const std::string ext = name.substr(name.size() - 4);
        const std::string lstem = to_ascii_lower(stem);
        const auto pos = lstem.rfind(".part");
        if (pos != std::string::npos) {
            const std::string_view digits = std::string_view(stem).substr(pos + 5);
            if (auto n = parse_uint(digits); n && *n >= 1) {
                VolumeNaming naming;
                naming.style = Style::NewParts;
                naming.directory = dir;
                naming.prefix = stem.substr(0, pos + 5);
                naming.ext = ext;
                naming.digit_width = digits.size();
                return std::pair{std::move(naming), *n - 1u};
            }
        }
        VolumeNaming naming;
        naming.style = Style::OldStyle;
        naming.directory = dir;
        naming.prefix = stem;
        naming.ext = ext;
        return std::pair{std::move(naming), std::size_t{0}};
    }

    // Old-style continuation: name.r00 .. name.z99 (or .R00 .. .Z99)
    const auto dot = name.rfind('.');
    if (dot != std::string::npos && dot + 4 == name.size()) {
        const char letter = name[dot + 1];
        const bool is_lower = (letter >= 'r' && letter <= 'z');
        const bool is_upper = (letter >= 'R' && letter <= 'Z');
        const std::string_view digits = std::string_view(name).substr(dot + 2, 2);
        if ((is_lower || is_upper) && all_ascii_digits(digits)) {
            if (auto n = parse_uint(digits)) {
                const std::size_t letter_off = is_upper
                    ? static_cast<std::size_t>(letter - 'R')
                    : static_cast<std::size_t>(letter - 'r');
                VolumeNaming naming;
                naming.style = Style::OldStyle;
                naming.directory = dir;
                naming.prefix = name.substr(0, dot);
                naming.ext = is_upper ? ".RAR" : ".rar";
                return std::pair{std::move(naming), (letter_off * 100u) + *n + 1u};
            }
        }
    }

    return std::nullopt;
}

std::filesystem::path VolumeNaming::path_for(std::size_t index) const {
    std::string fname;
    if (style == Style::NewParts) {
        std::string num = std::to_string(index + 1u);
        if (num.size() < digit_width) {
            num.insert(0, digit_width - num.size(), '0');
        }
        fname = prefix + num + ext;
    } else {
        if (index == 0) {
            fname = prefix + ext;
        } else {
            const std::size_t seq = index - 1u;
            const bool upper = (ext.size() >= 2 && ext[1] == 'R');
            const char base_letter = upper ? 'R' : 'r';
            const std::size_t letter_off = seq / 100u;
            if (letter_off > 8u) {
                return {};
            }
            const std::size_t num = seq % 100u;
            const char c = static_cast<char>(base_letter + static_cast<char>(letter_off));
            fname = prefix + ".";
            fname.push_back(c);
            if (num < 10u) {
                fname.push_back('0');
            }
            fname += std::to_string(num);
        }
    }
    const std::u8string u8fname(reinterpret_cast<const char8_t*>(fname.data()), fname.size());
    return directory.empty() ? std::filesystem::path(u8fname) : (directory / std::filesystem::path(u8fname));
}

VolumeSet::VolumeSet(std::shared_ptr<SeekableStream> single_stream)
    : single_(std::move(single_stream)) {}

VolumeSet::VolumeSet(std::vector<std::filesystem::path> volume_paths)
    : VolumeSet(std::move(volume_paths), nullptr) {}

VolumeSet::VolumeSet(std::vector<std::filesystem::path> volume_paths, std::unique_ptr<FileStream> initial_stream)
    : paths_(std::move(volume_paths)), open_files_(paths_.size()), last_used_(paths_.size(), 0u) {
    if (initial_stream != nullptr && !open_files_.empty()) {
        open_files_[0] = std::move(initial_stream);
        last_used_[0] = ++access_seq_;
        open_count_ = 1u;
    }
}

std::size_t VolumeSet::volume_count() const noexcept {
    return single_ ? std::size_t{1} : paths_.size();
}

std::uint32_t VolumeSet::add_volume_path(std::filesystem::path path) {
    const auto idx = static_cast<std::uint32_t>(paths_.size());
    paths_.push_back(std::move(path));
    open_files_.push_back(nullptr);
    last_used_.push_back(0u);
    return idx;
}

Result<SeekableStream*> VolumeSet::volume(std::uint32_t index) {
    if (single_) {
        if (index != 0) {
            return std::unexpected(make_error(ErrorCode::MissingVolume, "multi-volume not available on single stream"));
        }
        return single_.get();
    }
    if (index >= paths_.size()) {
        return std::unexpected(make_error(ErrorCode::MissingVolume, "requested volume index not available"));
    }
    if (!open_files_[index]) {
        const std::size_t cap = std::max<std::size_t>(1u, max_open_volumes_);
        while (open_count_ >= cap) {
            std::size_t victim = open_files_.size();
            std::uint64_t oldest_seq = std::numeric_limits<std::uint64_t>::max();
            for (std::size_t i = 0; i < open_files_.size(); ++i) {
                if (open_files_[i] && last_used_[i] < oldest_seq) {
                    oldest_seq = last_used_[i];
                    victim = i;
                }
            }
            if (victim >= open_files_.size()) {
                break;
            }
            open_files_[victim].reset();
            last_used_[victim] = 0u;
            --open_count_;
        }
        auto opened = FileStream::open(paths_[index]);
        if (!opened) {
            return std::unexpected(make_error(ErrorCode::MissingVolume, "failed to open volume: " + opened.error().message));
        }
        open_files_[index] = std::move(*opened);
        ++open_count_;
    }
    last_used_[index] = ++access_seq_;
    return open_files_[index].get();
}

namespace {

/// Thread-safe logical cursor view over a shared SeekableStream protected by a mutex.
class LockedSeekableStreamView final : public SeekableStream {
public:
    LockedSeekableStreamView(
        std::shared_ptr<SeekableStream> underlying,
        std::shared_ptr<std::mutex> mutex)
        : underlying_(std::move(underlying)), mutex_(std::move(mutex)) {}

    Result<std::size_t> read(std::span<std::byte> out) override {
        std::lock_guard lock(*mutex_);
        if (auto s = underlying_->seek(pos_); !s) {
            return std::unexpected(s.error());
        }
        auto r = underlying_->read(out);
        if (!r) {
            return std::unexpected(r.error());
        }
        pos_ += static_cast<std::uint64_t>(*r);
        return r;
    }

    VoidResult seek(std::uint64_t offset) override {
        std::lock_guard lock(*mutex_);
        auto sz = underlying_->size();
        if (!sz) {
            return std::unexpected(sz.error());
        }
        if (offset > *sz) {
            return std::unexpected(make_error(ErrorCode::UnexpectedEof, "seek past end of stream"));
        }
        pos_ = offset;
        return {};
    }

    Result<std::uint64_t> tell() const override {
        std::lock_guard lock(*mutex_);
        return pos_;
    }

    Result<std::uint64_t> size() const override {
        std::lock_guard lock(*mutex_);
        return underlying_->size();
    }

private:
    std::shared_ptr<SeekableStream> underlying_;
    std::shared_ptr<std::mutex> mutex_;
    std::uint64_t pos_ = 0;
};

} // namespace

VolumeSet VolumeSet::clone_for_worker(
    std::shared_ptr<std::mutex> stream_mutex,
    std::size_t max_open_volumes) const {
    if (!paths_.empty()) {
        VolumeSet cloned(paths_);
        cloned.max_open_volumes_ = std::max<std::size_t>(1u, std::min(max_open_volumes, kMaxOpenVolumes));
        return cloned;
    }
    if (single_) {
        if (!stream_mutex) {
            stream_mutex = std::make_shared<std::mutex>();
        }
        return VolumeSet(std::make_shared<LockedSeekableStreamView>(single_, std::move(stream_mutex)));
    }
    return VolumeSet(std::vector<std::filesystem::path>{});
}

SliceReader::SliceReader(VolumeSet& volumes, std::span<const DataSlice> slices)
    : volumes_(&volumes), slices_(slices) {
    for (const auto& s : slices_) {
        total_remaining_ += s.size;
    }
}

Result<std::size_t> SliceReader::read(std::span<std::byte> out) {
    if (out.empty()) {
        return std::size_t{0};
    }

    while (cur_remaining_ == 0) {
        if (next_slice_ >= slices_.size()) {
            return std::size_t{0};
        }
        const auto& s = slices_[next_slice_++];
        if (s.size == 0) {
            continue;
        }
        cur_vol_ = s.volume_index;
        cur_offset_ = s.offset;
        cur_remaining_ = s.size;
    }

    auto vol_res = volumes_->volume(cur_vol_);
    if (!vol_res) {
        return std::unexpected(vol_res.error());
    }
    SeekableStream* stream = *vol_res;

    auto pos_res = stream->tell();
    if (!pos_res) {
        return std::unexpected(pos_res.error());
    }
    if (*pos_res != cur_offset_) {
        if (auto seek_res = stream->seek(cur_offset_); !seek_res) {
            return std::unexpected(seek_res.error());
        }
    }

    const std::size_t want = static_cast<std::size_t>(
        std::min<std::uint64_t>(out.size(), cur_remaining_));
    auto got_res = stream->read(out.subspan(0, want));
    if (!got_res) {
        return std::unexpected(got_res.error());
    }
    if (*got_res == 0) {
        return std::unexpected(make_error(ErrorCode::UnexpectedEof, "truncated volume slice"));
    }
    cur_offset_ += *got_res;
    cur_remaining_ -= *got_res;
    total_remaining_ -= *got_res;
    return *got_res;
}

} // namespace unrarun::detail

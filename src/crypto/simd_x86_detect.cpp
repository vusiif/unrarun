// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/simd_x86.hpp"

#if defined(UNRARUN_HAS_X86_SIMD)
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#define UNRARUN_USE_MSVC_CPUID 1
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
#include <cpuid.h>
#define UNRARUN_USE_GCC_CPUID 1
#endif
#endif // defined(UNRARUN_HAS_X86_SIMD)

namespace unrarun::detail {

X86SimdFeatures detect_x86_simd() noexcept {
    X86SimdFeatures feat{};

#if defined(UNRARUN_USE_MSVC_CPUID)
    int regs[4] = {};
    __cpuid(regs, 0);
    const unsigned int max_leaf = static_cast<unsigned int>(regs[0]);
    if (max_leaf < 1u) {
        return feat;
    }

    __cpuid(regs, 1);
    const unsigned int leaf1_ecx = static_cast<unsigned int>(regs[2]);
    const bool ssse3 = (leaf1_ecx & (1u << 9u)) != 0u;
    const bool sse41 = (leaf1_ecx & (1u << 19u)) != 0u;
    const bool aes = (leaf1_ecx & (1u << 25u)) != 0u;

    bool sha = false;
    if (max_leaf >= 7u) {
        __cpuidex(regs, 7, 0);
        const unsigned int leaf7_ebx = static_cast<unsigned int>(regs[1]);
        sha = (leaf7_ebx & (1u << 29u)) != 0u;
    }

    feat.sse41 = sse41;
    feat.aesni = sse41 && aes;
    feat.shani = sse41 && ssse3 && sha;
#elif defined(UNRARUN_USE_GCC_CPUID)
    const unsigned int max_leaf = __get_cpuid_max(0u, nullptr);
    if (max_leaf < 1u) {
        return feat;
    }

    unsigned int eax = 0u;
    unsigned int ebx = 0u;
    unsigned int ecx = 0u;
    unsigned int edx = 0u;
    if (__get_cpuid(1u, &eax, &ebx, &ecx, &edx) == 0) {
        return feat;
    }

    const bool ssse3 = (ecx & (1u << 9u)) != 0u;
    const bool sse41 = (ecx & (1u << 19u)) != 0u;
    const bool aes = (ecx & (1u << 25u)) != 0u;

    bool sha = false;
    if (max_leaf >= 7u) {
        if (__get_cpuid_count(7u, 0u, &eax, &ebx, &ecx, &edx) != 0) {
            sha = (ebx & (1u << 29u)) != 0u;
        }
    }

    feat.sse41 = sse41;
    feat.aesni = sse41 && aes;
    feat.shani = sse41 && ssse3 && sha;
#endif

    return feat;
}

} // namespace unrarun::detail

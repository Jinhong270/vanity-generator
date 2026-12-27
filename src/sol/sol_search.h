#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "../common/ed25519_search.h"
#define SOL_CONSTANT
#else
#define SOL_CONSTANT __constant
#endif

enum {
    kSolMinLength = 32,
    kSolMaxLength = 44
};

typedef struct SolTarget {
    uint64_t allowed[kSolMaxLength - kSolMinLength + 1][kSolMaxLength];
} SolTarget;

VG_HOST_DEVICE bool sol_match_public(VG_IN(F25519) pub, SOL_CONSTANT const SolTarget* target)
{
    const uint32_t base = 58u * 58u * 58u * 58u;
    uint32_t chunks[kSolMaxLength / 4] = {0};
    int zeros = 0;
    for (int i = 0; i < 32; ++i) {
        uint32_t carry = (pub.v[i / 4] >> (8 * (i % 4))) & 255u;
        zeros += (int)(i == zeros && carry == 0);
        VG_UNROLL
        for (int j = 0; j < kSolMaxLength / 4; ++j) {
            const uint32_t v = (chunks[j] << 8) | carry;
            chunks[j] = v % base;
            carry = v / base;
        }
    }
    int length = zeros;
    VG_UNROLL
    for (int i = 0; i < kSolMaxLength / 4; ++i) {
        const uint32_t top = chunks[i];
        if (top != 0) {
            length = zeros + 4 * i + 1 + (top >= 58u) + (top >= 58u * 58u) + (top >= 58u * 58u * 58u);
        }
    }
    int position = length;
    for (int i = 0; i < kSolMaxLength / 4 && position; ++i) {
        uint32_t v = chunks[i];
        for (int j = 0; j < 4 && position; ++j) {
            const uint64_t mask = target->allowed[length - kSolMinLength][--position];
            if (((mask >> (v % 58u)) & 1ull) == 0) {
                return false;
            }
            v /= 58u;
        }
    }
    return true;
}

VG_HOST_DEVICE bool sol_match_key(const uint8_t* seed, VG_ED_TABLE const uint32_t* table, SOL_CONSTANT const SolTarget* target)
{
    return sol_match_public(ed25519_public_key(seed, table), target);
}

VG_HOST_DEVICE void sol_match_seeds(VG_GLOBAL const uint8_t* seeds, VG_ED_TABLE const uint32_t* table,
                                    SOL_CONSTANT const SolTarget* target, VG_GLOBAL uint8_t* matches, uint32_t count, uint32_t lane)
{
    F25519 pub[kEd25519Batch];
    const uint32_t size = ed25519_public_batch(seeds, table, count, lane, pub);
    for (uint32_t i = 0; i < size; ++i) {
        matches[lane + i * ed25519_key_lanes(count)] = sol_match_public(pub[i], target);
    }
}

#if !defined(__OPENCL_C_VERSION__) || defined(VG_SOL_MNEMONIC)
VG_HOST_DEVICE bool sol_match_mnemonic(VG_GLOBAL const uint8_t* entropy, VG_ED_TABLE const uint32_t* table,
                                       SOL_CONSTANT const SolTarget* target, VG_GLOBAL const MnemonicParams* params,
                                       VG_GLOBAL const char* words)
{
    uint8_t bytes[32], phrase[kMnemonicMaxBytes], seed[32];
    for (uint32_t i = 0; i < params->entropy_len; ++i) {
        bytes[i] = entropy[i];
    }
    const uint32_t length = mnemonic_build(bytes, params->entropy_len, words, phrase);
    slip10_ed25519_seed(phrase, length, *params, 501, 4, seed);
    return sol_match_key(seed, table, target);
}
#endif

#undef SOL_CONSTANT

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

VG_HOST_DEVICE bool sol_match_key(const uint8_t* seed, VG_GLOBAL const uint32_t* table, SOL_CONSTANT const SolTarget* target)
{
    const F25519 pub = ed25519_public_key(seed, table);
    uint8_t digits[kSolMaxLength];
    int length = 0;
    int zeros = 0;
    for (int i = 0; i < 32; ++i) {
        uint32_t carry = (pub.v[i / 4] >> (8 * (i % 4))) & 255u;
        if (carry == 0 && length == 0) {
            ++zeros;
        }
        for (int j = 0; j < length; ++j) {
            carry += 256u * digits[j];
            digits[j] = (uint8_t)(carry % 58u);
            carry /= 58u;
        }
        while (carry != 0) {
            digits[length++] = (uint8_t)(carry % 58u);
            carry /= 58u;
        }
    }
    for (int i = 0; i < zeros; ++i) {
        digits[length++] = 0;
    }
    for (int i = 0; i < length; ++i) {
        const uint64_t mask = target->allowed[length - kSolMinLength][i];
        if (((mask >> digits[length - 1 - i]) & 1ull) == 0) {
            return false;
        }
    }
    return true;
}

VG_HOST_DEVICE bool sol_match_seed(VG_GLOBAL const uint8_t* seed, VG_GLOBAL const uint32_t* table, SOL_CONSTANT const SolTarget* target)
{
    uint8_t bytes[32];
    VG_UNROLL
    for (int i = 0; i < 32; ++i) {
        bytes[i] = seed[i];
    }
    return sol_match_key(bytes, table, target);
}

#if !defined(__OPENCL_C_VERSION__) || defined(VG_SOL_MNEMONIC)
VG_HOST_DEVICE bool sol_match_mnemonic(VG_GLOBAL const uint8_t* entropy, VG_GLOBAL const uint32_t* table,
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

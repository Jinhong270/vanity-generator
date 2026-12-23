#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "../common/bip39.h"
#include "../onion/fe25519.h"
#define SOL_CONSTANT
#else
#define SOL_CONSTANT __constant
#endif

enum {
    kSolMinLength = 32,
    kSolMaxLength = 44,
    kSolTableWords = 64 * 16 * 32
};

typedef struct SolTarget {
    uint64_t allowed[kSolMaxLength - kSolMinLength + 1][kSolMaxLength];
} SolTarget;

typedef struct SolPoint {
    F25519 x, y, z, t;
} SolPoint;

VG_HOST_DEVICE void sol_add_cached(SolPoint* p, VG_GLOBAL const uint32_t* row, uint32_t digit)
{
    F25519 q[4];
    VG_UNROLL
    for (int i = 0; i < 4; ++i) {
        q[i] = f25519_from_u32(0);
    }
    for (uint32_t j = 0; j < 16; ++j) {
        const uint32_t mask = 0u - (uint32_t)(digit == j);
        VG_UNROLL
        for (int i = 0; i < 32; ++i) {
            q[i / 8].v[i % 8] |= row[j * 32 + i] & mask;
        }
    }
    F25519 a, b, c, d, e, f, g, h;
    f25519_sub(&a, p->y, p->x);
    f25519_mul(&a, a, q[0]);
    f25519_add(&b, p->y, p->x);
    f25519_mul(&b, b, q[1]);
    f25519_mul(&c, p->t, q[2]);
    f25519_mul(&d, p->z, q[3]);
    f25519_sub(&e, b, a);
    f25519_sub(&f, d, c);
    f25519_add(&g, d, c);
    f25519_add(&h, b, a);
    f25519_mul(&p->x, e, f);
    f25519_mul(&p->y, g, h);
    f25519_mul(&p->z, f, g);
    f25519_mul(&p->t, e, h);
}

VG_NOINLINE F25519 sol_public_key(const uint8_t* seed, VG_GLOBAL const uint32_t* table)
{
    uint8_t hash[64];
    sha512_hash_bytes(seed, 32, hash);
    hash[0] &= 248;
    hash[31] = (hash[31] & 63) | 64;
    SolPoint p;
    p.x = p.t = f25519_from_u32(0);
    p.y = p.z = f25519_from_u32(1);
    for (int i = 0; i < 64; ++i) {
        const uint32_t digit = (hash[i / 2] >> (4 * (i % 2))) & 15u;
        sol_add_cached(&p, table + i * 16 * 32, digit);
    }
    F25519 inverse, x, y;
    f25519_inv(&inverse, p.z);
    f25519_mul(&x, p.x, inverse);
    f25519_mul(&y, p.y, inverse);
    f25519_freeze(&x, x);
    f25519_freeze(&y, y);
    y.v[7] |= (x.v[0] & 1u) << 31;
    return y;
}

VG_HOST_DEVICE bool sol_match_key(const uint8_t* seed, VG_GLOBAL const uint32_t* table, SOL_CONSTANT const SolTarget* target)
{
    const F25519 pub = sol_public_key(seed, table);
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
VG_NOINLINE void sol_derive_seed(const uint8_t* phrase, uint32_t length, VG_IN(Bip39Params) params, uint8_t seed[32])
{
    uint64_t ipad[8], opad[8], words[8];
    hmac_sha512_init(phrase, length, ipad, opad);
    pbkdf2_sha512_2048(ipad, opad, params.salt, params.salt_blocks, words);
    uint8_t master[64];
    for (int i = 0; i < 8; ++i) {
        sha_store_be64(master + 8 * i, words[i]);
    }
    const uint8_t label[] = {'e', 'd', '2', '5', '5', '1', '9', ' ', 's', 'e', 'e', 'd'};
    uint8_t node[64];
    hmac_sha512_oneblock(label, 12, master, 64, node);
    const uint32_t path[] = {44u, 501u, 0u, 0u};
    uint8_t child[37];
    child[0] = 0;
    for (int level = 0; level < 4; ++level) {
        for (int i = 0; i < 32; ++i) {
            child[i + 1] = node[i];
        }
        be32_put(child + 33, path[level] | 0x80000000u);
        hmac_sha512_oneblock(node + 32, 32, child, 37, node);
    }
    for (int i = 0; i < 32; ++i) {
        seed[i] = node[i];
    }
#if !defined(__OPENCL_C_VERSION__) && !defined(__CUDA_ARCH__)
    secure_wipe(ipad, sizeof(ipad));
    secure_wipe(opad, sizeof(opad));
    secure_wipe(words, sizeof(words));
    secure_wipe(master, sizeof(master));
    secure_wipe(node, sizeof(node));
    secure_wipe(child, sizeof(child));
#endif
}

VG_HOST_DEVICE bool sol_match_mnemonic(VG_GLOBAL const uint8_t* entropy, VG_GLOBAL const uint32_t* table,
                                       SOL_CONSTANT const SolTarget* target, VG_GLOBAL const Bip39Params* params,
                                       VG_GLOBAL const char* words)
{
    uint8_t bytes[32], phrase[kMnemonicMaxBytes], seed[32];
    for (uint32_t i = 0; i < params->entropy_len; ++i) {
        bytes[i] = entropy[i];
    }
    const uint32_t length = mnemonic_build(bytes, params->entropy_len, words, phrase);
    sol_derive_seed(phrase, length, *params, seed);
    return sol_match_key(seed, table, target);
}
#endif

#undef SOL_CONSTANT

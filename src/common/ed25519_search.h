#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "bip39.h"
#include "../onion/fe25519.h"
#endif

#if defined(__OPENCL_C_VERSION__)
#define VG_ED_TABLE __constant
#else
#define VG_ED_TABLE
#endif

enum {
    kEd25519Batch = 8,
    kEd25519Windows = 64,
    kEd25519Entries = 8,
    kEd25519EntryWords = 3 * 8,
    kEd25519TableWords = kEd25519Windows * kEd25519Entries * kEd25519EntryWords
};

typedef struct Ed25519Point {
    F25519 x, y, z, t;
} Ed25519Point;

VG_HOST_DEVICE void ed25519_swap(F25519* a, F25519* b, uint32_t mask)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint32_t t = (a->v[i] ^ b->v[i]) & mask;
        a->v[i] ^= t;
        b->v[i] ^= t;
    }
}

VG_HOST_DEVICE void ed25519_add_cached(Ed25519Point* p, VG_ED_TABLE const uint32_t* row, uint32_t digit, uint32_t negative)
{
    F25519 q[3];
    q[0] = q[1] = f25519_from_u32((uint32_t)(digit == 0));
    q[2] = f25519_from_u32(0);
    for (uint32_t j = 0; j < kEd25519Entries; ++j) {
        const uint32_t mask = 0u - (uint32_t)(digit == j + 1);
        VG_UNROLL
        for (int i = 0; i < kEd25519EntryWords; ++i) {
            q[i / 8].v[i % 8] |= row[j * kEd25519EntryWords + i] & mask;
        }
    }
    ed25519_swap(&q[0], &q[1], negative);
    F25519 a, b, c, d, e, f, g, h;
    f25519_sub(&a, p->y, p->x);
    f25519_mul(&a, a, q[0]);
    f25519_add(&b, p->y, p->x);
    f25519_mul(&b, b, q[1]);
    f25519_mul(&c, p->t, q[2]);
    f25519_add(&d, p->z, p->z);
    f25519_sub(&e, b, a);
    f25519_sub(&f, d, c);
    f25519_add(&g, d, c);
    ed25519_swap(&f, &g, negative);
    f25519_add(&h, b, a);
    f25519_mul(&p->x, e, f);
    f25519_mul(&p->y, g, h);
    f25519_mul(&p->z, f, g);
    f25519_mul(&p->t, e, h);
}

VG_HOST_DEVICE Ed25519Point ed25519_public_point(const uint8_t* seed, VG_ED_TABLE const uint32_t* table)
{
    uint8_t hash[64];
    sha512_hash_bytes(seed, 32, hash);
    hash[0] &= 248;
    hash[31] = (hash[31] & 63) | 64;
    Ed25519Point p;
    p.x = p.t = f25519_from_u32(0);
    p.y = p.z = f25519_from_u32(1);
    uint32_t carry = 0;
    for (int i = 0; i < kEd25519Windows; ++i) {
        const uint32_t value = ((hash[i / 2] >> (4 * (i % 2))) & 15u) + carry;
        carry = ((value + 8) >> 4) & (uint32_t)(i + 1 < kEd25519Windows);
        const uint32_t negative = 0u - carry;
        const uint32_t digit = (value & ~negative) | ((16u - value) & negative);
        ed25519_add_cached(&p, table + i * kEd25519Entries * kEd25519EntryWords, digit, negative);
    }
    return p;
}

VG_HOST_DEVICE F25519 ed25519_encode(VG_IN(Ed25519Point) p, VG_IN(F25519) inverse)
{
    F25519 x, y;
    f25519_mul(&x, p.x, inverse);
    f25519_mul(&y, p.y, inverse);
    f25519_freeze(&x, x);
    f25519_freeze(&y, y);
    y.v[7] |= (x.v[0] & 1u) << 31;
    return y;
}

VG_NOINLINE F25519 ed25519_public_key(const uint8_t* seed, VG_ED_TABLE const uint32_t* table)
{
    const Ed25519Point p = ed25519_public_point(seed, table);
    F25519 inverse;
    f25519_inv(&inverse, p.z);
    return ed25519_encode(p, inverse);
}

VG_NOINLINE Ed25519Point ed25519_seed_point(VG_GLOBAL const uint8_t* input, VG_ED_TABLE const uint32_t* table)
{
    uint8_t seed[32];
    VG_UNROLL
    for (int j = 0; j < 32; ++j) {
        seed[j] = input[j];
    }
    return ed25519_public_point(seed, table);
}

VG_HOST_DEVICE uint32_t ed25519_key_lanes(uint32_t count)
{
    return (count + kEd25519Batch - 1) / kEd25519Batch;
}

VG_HOST_DEVICE uint32_t ed25519_public_batch(VG_GLOBAL const uint8_t* seeds, VG_ED_TABLE const uint32_t* table,
                                              uint32_t count, uint32_t lane, F25519 pub[kEd25519Batch])
{
    const uint32_t stride = ed25519_key_lanes(count);
    if (lane >= stride) {
        return 0;
    }
    Ed25519Point points[kEd25519Batch];
    F25519 prefix[kEd25519Batch];
    points[0] = ed25519_seed_point(seeds + 32 * lane, table);
    prefix[0] = points[0].z;
    uint32_t size = 1;
    for (uint32_t index = lane + stride; index < count; index += stride) {
        points[size] = ed25519_seed_point(seeds + 32 * index, table);
        f25519_mul(&prefix[size], prefix[size - 1], points[size].z);
        ++size;
    }
    F25519 inverse;
    f25519_inv(&inverse, prefix[size - 1]);
    for (uint32_t i = size - 1; i > 0; --i) {
        F25519 zi;
        f25519_mul(&zi, prefix[i - 1], inverse);
        f25519_mul(&inverse, inverse, points[i].z);
        pub[i] = ed25519_encode(points[i], zi);
    }
    pub[0] = ed25519_encode(points[0], inverse);
    return size;
}

#if !defined(__OPENCL_C_VERSION__) || defined(VG_SOL_MNEMONIC) || defined(VG_TON_MNEMONIC)
VG_NOINLINE void slip10_ed25519_seed(const uint8_t* phrase, uint32_t length, VG_IN(MnemonicParams) params,
                                      uint32_t coin, uint32_t levels, uint8_t seed[32])
{
    uint64_t ipad[8], opad[8], words[8];
    hmac_sha512_init(phrase, length, ipad, opad);
    pbkdf2_sha512_2048(ipad, opad, params.blocks, params.block_count, words);
    uint8_t master[64];
    for (int i = 0; i < 8; ++i) {
        sha_store_be64(master + 8 * i, words[i]);
    }
    const uint8_t label[] = {'e', 'd', '2', '5', '5', '1', '9', ' ', 's', 'e', 'e', 'd'};
    uint8_t node[64];
    hmac_sha512_oneblock(label, 12, master, 64, node);
    const uint32_t path[] = {44u, coin, 0u, 0u};
    uint8_t child[37];
    child[0] = 0;
    for (uint32_t level = 0; level < levels; ++level) {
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
#endif

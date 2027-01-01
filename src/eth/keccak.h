#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "secp256k1.h"
#endif

VG_HOST_DEVICE uint64_t keccak_rotl(uint64_t x, int n)
{
    return (x << n) | (x >> (64 - n));
}

VG_HOST_DEVICE uint32_t keccak_bswap32(uint32_t x)
{
    return (x << 24) | ((x & 0xFF00u) << 8) | ((x >> 8) & 0xFF00u) | (x >> 24);
}

#if defined(__OPENCL_C_VERSION__)
__constant
#elif defined(__CUDA_ARCH__)
static __device__ __constant__
#else
static constexpr
#endif
uint64_t kKeccakRounds[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull,
    0x000000000000808bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
    0x000000000000008aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull, 0x8000000000008003ull,
    0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
    0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull
};

VG_HOST_DEVICE void keccak_f1600(uint64_t s[25])
{
    const int rotc[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    const int piln[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

#if defined(__CUDA_ARCH__) || (defined(__OPENCL_C_VERSION__) && !defined(VG_PORTABLE))
    _Pragma("unroll 2")
#endif
    for (int round = 0; round < 24; ++round) {
        uint64_t bc[5];
        VG_UNROLL
        for (int i = 0; i < 5; ++i) {
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        }
        VG_UNROLL
        for (int i = 0; i < 5; ++i) {
            const uint64_t d = bc[(i + 4) % 5] ^ keccak_rotl(bc[(i + 1) % 5], 1);
            VG_UNROLL
            for (int j = 0; j < 25; j += 5) {
                s[j + i] ^= d;
            }
        }
        uint64_t t = s[1];
        VG_UNROLL
        for (int i = 0; i < 24; ++i) {
            const int j = piln[i];
            const uint64_t saved = s[j];
            s[j] = keccak_rotl(t, rotc[i]);
            t = saved;
        }
        VG_UNROLL
        for (int j = 0; j < 25; j += 5) {
            VG_UNROLL
            for (int i = 0; i < 5; ++i) {
                bc[i] = s[j + i];
            }
            VG_UNROLL
            for (int i = 0; i < 5; ++i) {
                s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        s[0] ^= kKeccakRounds[round];
    }
}

VG_HOST_DEVICE void keccak_address_words(VG_IN(Fe) x, VG_IN(Fe) y, uint32_t out[5])
{
    uint64_t s[25];
    VG_UNROLL
    for (int i = 0; i < 25; ++i) {
        s[i] = 0ull;
    }
    VG_UNROLL
    for (int j = 0; j < 4; ++j) {
        s[j] = (uint64_t)(keccak_bswap32(x.v[7 - 2 * j])) | ((uint64_t)(keccak_bswap32(x.v[6 - 2 * j])) << 32);
        s[4 + j] = (uint64_t)(keccak_bswap32(y.v[7 - 2 * j])) | ((uint64_t)(keccak_bswap32(y.v[6 - 2 * j])) << 32);
    }
    s[8] = 0x0000000000000001ull;
    s[16] = 0x8000000000000000ull;
    keccak_f1600(s);
    out[0] = keccak_bswap32((uint32_t)(s[1] >> 32));
    out[1] = keccak_bswap32((uint32_t)(s[2]));
    out[2] = keccak_bswap32((uint32_t)(s[2] >> 32));
    out[3] = keccak_bswap32((uint32_t)(s[3]));
    out[4] = keccak_bswap32((uint32_t)(s[3] >> 32));
}

VG_NOINLINE uint64_t eth_checksum_upper_bits(const uint32_t words[5])
{
    uint64_t s[25];
    VG_UNROLL
    for (int i = 0; i < 25; ++i) {
        s[i] = 0ull;
    }
    VG_UNROLL
    for (int w = 0; w < 5; ++w) {
        uint64_t lane = 0ull;
        VG_UNROLL
        for (int k = 0; k < 8; ++k) {
            const uint32_t nibble = (words[w] >> (28 - 4 * k)) & 0xFu;
            const uint64_t ch = nibble < 10u ? (uint64_t)(0x30u + nibble) : (uint64_t)(0x57u + nibble);
            lane |= ch << (8 * k);
        }
        s[w] = lane;
    }
    s[5] = 0x0000000000000001ull;
    s[16] = 0x8000000000000000ull;
    keccak_f1600(s);
    uint64_t bits = 0ull;
    VG_UNROLL
    for (int i = 0; i < 40; ++i) {
        const uint32_t nibble = (words[i >> 3] >> (28 - 4 * (i & 7))) & 0xFu;
        const int byte_index = i >> 1;
        const uint32_t hash_byte = (uint32_t)(s[byte_index >> 3] >> (8 * (byte_index & 7))) & 0xFFu;
        const uint32_t hash_nibble = (i & 1) != 0 ? (hash_byte & 15u) : (hash_byte >> 4);
        if (nibble >= 10u && hash_nibble >= 8u) {
            bits |= (uint64_t)1 << i;
        }
    }
    return bits;
}

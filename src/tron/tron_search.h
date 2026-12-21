#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "../eth/eth_search.h"
#endif

enum {
    kTronLength = 34,
    kTronMaxRanges = 32,
    kTronVersion = 0x41u,
    kBase58Chunk = 656356768u
};
#define kTronCoinType 0x800000C3u

typedef struct TronRange {
    uint32_t low[5];
    uint32_t high[5];
} TronRange;

typedef struct TronTarget {
    uint64_t allowed[kTronLength];
    TronRange ranges[kTronMaxRanges];
    uint32_t range_count;
    uint32_t first_fixed;
} TronTarget;

VG_HOST_DEVICE bool tron_less(const uint32_t a[5], const uint32_t b[5])
{
    VG_UNROLL
    for (int i = 0; i < 5; ++i) {
        if (a[i] != b[i]) {
            return a[i] < b[i];
        }
    }
    return false;
}

VG_HOST_DEVICE bool tron_in_ranges(const uint32_t words[5], VG_IN(TronTarget) target)
{
    for (uint32_t i = 0; i < target.range_count; ++i) {
        if (!tron_less(words, target.ranges[i].low) && !tron_less(target.ranges[i].high, words)) {
            return true;
        }
    }
    return false;
}

VG_HOST_DEVICE uint32_t tron_checksum(const uint32_t words[5])
{
    uint8_t payload[21];
    payload[0] = (uint8_t)(kTronVersion);
    VG_UNROLL
    for (int i = 0; i < 5; ++i) {
        be32_put(payload + 1 + 4 * i, words[i]);
    }
    uint8_t first[32];
    sha256_oneblock(payload, 21u, first);
    uint8_t second[32];
    sha256_oneblock(first, 32u, second);
    return ((uint32_t)(second[0]) << 24) | ((uint32_t)(second[1]) << 16) |
           ((uint32_t)(second[2]) << 8) | (uint32_t)(second[3]);
}

VG_NOINLINE bool tron_characters_match(const uint32_t words[5], VG_IN(TronTarget) target)
{
    uint32_t limb[7] = {kTronVersion, words[0], words[1], words[2], words[3], words[4], tron_checksum(words)};
    const int first = (int)(target.first_fixed);
    int position = kTronLength - 1;
    while (position >= first) {
        uint32_t rest = 0u;
        VG_UNROLL
        for (int i = 0; i < 7; ++i) {
            const uint64_t current = ((uint64_t)(rest) << 32) | limb[i];
            limb[i] = (uint32_t)(current / kBase58Chunk);
            rest = (uint32_t)(current % kBase58Chunk);
        }
        for (int k = 0; k < 5 && position >= first; ++k) {
            if (((target.allowed[position] >> (rest % 58u)) & 1ull) == 0ull) {
                return false;
            }
            rest /= 58u;
            --position;
        }
    }
    return true;
}

VG_HOST_DEVICE bool address_hit(const uint32_t words[5], VG_IN(TronTarget) target)
{
    return tron_in_ranges(words, target) && tron_characters_match(words, target);
}

VG_HOST_DEVICE bool tron_derive_key(const uint64_t seed[8], VG_GLOBAL const Aff* table, Sc* key)
{
    uint8_t chain[32];
    return bip32_master(seed, key, chain) && bip32_child(key, chain, 0x8000002Cu, table) &&
           bip32_child(key, chain, kTronCoinType, table) && bip32_child(key, chain, 0x80000000u, table) &&
           bip32_child(key, chain, 0u, table) && bip32_child(key, chain, 0u, table);
}

VG_HOST_DEVICE bool tron_mnemonic_address(const uint8_t* entropy, VG_IN(EthMnemonicParams) params, VG_GLOBAL const char* words, VG_GLOBAL const Aff* table,
                                          uint32_t address[5])
{
    uint8_t phrase[kMnemonicMaxBytes];
    const uint32_t length = mnemonic_build(entropy, params.entropy_len, words, phrase);
    uint64_t ipad[8];
    uint64_t opad[8];
    hmac_sha512_init(phrase, length, ipad, opad);
    uint64_t seed[8];
    pbkdf2_sha512_2048(ipad, opad, params.salt, params.salt_blocks, seed);
    Sc key;
    return tron_derive_key(seed, table, &key) && eth_address_words(key, table, address);
}

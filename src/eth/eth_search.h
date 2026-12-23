#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "mnemonic_core.h"
#include "../common/sha1_search.h"
#endif

enum {
    kEthBatch = 128,
    kEthMaxSaltBlocks = kBip39MaxSaltBlocks
};

typedef struct EthTarget {
    Sha1Target nibbles;
    uint64_t case_mask;
    uint64_t case_upper;
} EthTarget;

typedef struct EthMnemonicParams {
    uint32_t entropy_len;
    uint32_t salt_blocks;
    uint64_t salt[kEthMaxSaltBlocks][16];
    EthTarget target;
} EthMnemonicParams;

VG_HOST_DEVICE bool eth_target_hit(const uint32_t words[5], VG_IN(EthTarget) target)
{
    if (!sha1_target_hit(words, target.nibbles)) {
        return false;
    }
    if (target.case_mask == 0ull) {
        return true;
    }
    return ((eth_checksum_upper_bits(words) ^ target.case_upper) & target.case_mask) == 0ull;
}

#if !defined(VG_TRON)
VG_HOST_DEVICE bool address_hit(const uint32_t words[5], VG_IN(EthTarget) target)
{
    return eth_target_hit(words, target);
}
#endif

VG_HOST_DEVICE bool eth_mnemonic_key(const uint8_t* entropy, VG_IN(EthMnemonicParams) params, VG_GLOBAL const char* words, VG_GLOBAL const Aff* table, Sc* key)
{
    uint8_t phrase[kMnemonicMaxBytes];
    const uint32_t length = mnemonic_build(entropy, params.entropy_len, words, phrase);
    uint64_t ipad[8];
    uint64_t opad[8];
    hmac_sha512_init(phrase, length, ipad, opad);
    uint64_t seed[8];
    pbkdf2_sha512_2048(ipad, opad, params.salt, params.salt_blocks, seed);
    return bip32_derive_eth(seed, table, key);
}

VG_HOST_DEVICE bool eth_mnemonic_address(const uint8_t* entropy, VG_IN(EthMnemonicParams) params, VG_GLOBAL const char* words, VG_GLOBAL const Aff* table,
                                         uint32_t address[5])
{
    Sc key;
    if (!eth_mnemonic_key(entropy, params, words, table, &key)) {
        return false;
    }
    return eth_address_words(key, table, address);
}

#if !defined(__OPENCL_C_VERSION__)
#include "key_search.h"
#endif

#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "../eth/sha2.h"
#include "secure.h"
#endif

enum {
    kMnemonicMaxBytes = 215,
    kWordSlot = 8,
    kWordCount = 2048,
    kBip39MaxSaltBlocks = 3
};

VG_HOST_DEVICE uint32_t mnemonic_from_bits(const uint8_t* bits, uint32_t words, VG_GLOBAL const char* table, uint8_t* out)
{
    uint32_t pos = 0;
    for (uint32_t w = 0; w < words; ++w) {
        uint32_t index = 0;
        for (uint32_t b = 0; b < 11u; ++b) {
            const uint32_t bit = w * 11u + b;
            index = (index << 1) | ((bits[bit >> 3] >> (7u - (bit & 7u))) & 1u);
        }
        VG_GLOBAL const char* word = table + index * kWordSlot;
        if (w != 0) {
            out[pos++] = 0x20;
        }
        for (uint32_t c = 0; c < kWordSlot && word[c] != 0; ++c) {
            out[pos++] = (uint8_t)(word[c]);
        }
    }
    return pos;
}

VG_HOST_DEVICE uint32_t mnemonic_build(const uint8_t* entropy, uint32_t entropy_len, VG_GLOBAL const char* table, uint8_t* out)
{
    uint8_t digest[32];
    sha256_oneblock(entropy, entropy_len, digest);
    uint8_t bits[33];
    for (uint32_t i = 0; i < entropy_len; ++i) {
        bits[i] = entropy[i];
    }
    bits[entropy_len] = digest[0];
    const uint32_t words = entropy_len * 3u / 4u;
    return mnemonic_from_bits(bits, words, table, out);
}

VG_HOST_DEVICE void be32_put(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

typedef struct MnemonicParams {
    uint32_t entropy_len;
    uint32_t block_count;
    uint64_t blocks[kBip39MaxSaltBlocks][16];
} MnemonicParams;

#if !defined(__OPENCL_C_VERSION__)
const std::vector<char>& bip39_flat_words();
bool bip39_words_ok(std::string& error);
bool validate_passphrase(const char* passphrase, size_t size, std::string& error);
bool prepare_hmac_message(const uint8_t* data, size_t size, MnemonicParams& params, std::string& error);
bool bip39_make_params(uint32_t words, const char* passphrase, size_t passphrase_size, MnemonicParams& params, std::string& error);
#endif

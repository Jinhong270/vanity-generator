#pragma once

#include "mnemonic_core.h"

constexpr int kEthBatch = 128;
constexpr uint32_t kEthMaxSaltBlocks = 3;

struct EthTarget {
    Sha1Target nibbles;
    uint64_t case_mask;
    uint64_t case_upper;
};

struct EthMnemonicParams {
    uint32_t entropy_len;
    uint32_t salt_blocks;
    uint64_t salt[kEthMaxSaltBlocks][16];
    EthTarget target;
};

VG_HOST_DEVICE bool eth_target_hit(const uint32_t words[5], const EthTarget& target)
{
    if (!sha1_target_hit(words, target.nibbles)) {
        return false;
    }
    if (target.case_mask == 0ull) {
        return true;
    }
    return ((eth_checksum_upper_bits(words) ^ target.case_upper) & target.case_mask) == 0ull;
}

VG_HOST_DEVICE bool address_hit(const uint32_t words[5], const EthTarget& target)
{
    return eth_target_hit(words, target);
}

template <typename Target>
VG_HOST_DEVICE uint32_t eth_key_batch(Fe& px, Fe& py, const uint32_t* multiples, const Target& target)
{
    Fe prefix[kEthBatch];
    const Fe one = u256_from_u32(1u);
    Fe running = one;
    for (int i = 0; i < kEthBatch; ++i) {
        Fe gx;
        fe_load(gx, multiples + 16 * i);
        Fe dx;
        fe_sub(dx, gx, px);
        if (u256_is_zero(dx)) {
            dx = one;
        }
        if (i == 0) {
            running = dx;
        } else {
            fe_mul(running, running, dx);
        }
        prefix[i] = running;
    }
    Fe inv_all;
    fe_inv(inv_all, running);
    uint32_t hit = 0;
    Fe next_x = px;
    Fe next_y = py;
    for (int i = kEthBatch - 1; i >= 0; --i) {
        Fe gx;
        Fe gy;
        fe_load(gx, multiples + 16 * i);
        fe_load(gy, multiples + 16 * i + 8);
        Fe inv_i;
        if (i > 0) {
            Fe dx;
            fe_sub(dx, gx, px);
            if (u256_is_zero(dx)) {
                dx = one;
            }
            fe_mul(inv_i, inv_all, prefix[i - 1]);
            fe_mul(inv_all, inv_all, dx);
        } else {
            inv_i = inv_all;
        }
        Fe num, lambda, lambda2, rx, ry, diff;
        fe_sub(num, gy, py);
        fe_mul(lambda, num, inv_i);
        fe_sqr(lambda2, lambda);
        fe_sub(rx, lambda2, px);
        fe_sub(rx, rx, gx);
        fe_sub(diff, px, rx);
        fe_mul(ry, lambda, diff);
        fe_sub(ry, ry, py);
        uint32_t words[5];
        keccak_address_words(rx, ry, words);
        if (address_hit(words, target)) {
            hit = static_cast<uint32_t>(i + 1);
        }
        if (i == kEthBatch - 1) {
            next_x = rx;
            next_y = ry;
        }
    }
    px = next_x;
    py = next_y;
    return hit;
}

template <typename Target>
VG_HOST_DEVICE uint32_t eth_key_thread(uint32_t* point, uint32_t batches, const uint32_t* multiples, const Target& target)
{
    Fe px;
    Fe py;
    fe_load(px, point);
    fe_load(py, point + 8);
    for (uint32_t b = 0; b < batches; ++b) {
        const uint32_t index = eth_key_batch(px, py, multiples, target);
        if (index != 0u) {
            return b * static_cast<uint32_t>(kEthBatch) + index;
        }
    }
    fe_store(point, px);
    fe_store(point + 8, py);
    return 0u;
}

VG_HOST_DEVICE bool eth_mnemonic_key(const uint8_t* entropy, const EthMnemonicParams& params, const char* words, const Aff* table, Sc& key)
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

VG_HOST_DEVICE bool eth_mnemonic_address(const uint8_t* entropy, const EthMnemonicParams& params, const char* words, const Aff* table,
                                         uint32_t address[5])
{
    Sc key;
    if (!eth_mnemonic_key(entropy, params, words, table, key)) {
        return false;
    }
    return eth_address_words(key, table, address);
}

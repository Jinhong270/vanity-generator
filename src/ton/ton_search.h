#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "../common/ed25519_search.h"
#define TON_CONSTANT
#else
#define TON_CONSTANT __constant
#endif

enum {
    kTonLength = 48,
    kTonNativeBytes = 33,
    kTonSeedRounds = 100000,
    kTonRoundsPerLaunch = 5000,
    kTonMaxSeeds = 16384,
    kTonMatch = 0,
    kTonCheckPassword = 1,
    kTonCheckPhrase = 2,
    kTonFinish = 3
};

typedef struct TonSeedState {
    uint64_t ipad[8], opad[8], u[8], digest[8];
} TonSeedState;

typedef struct TonTarget {
    uint64_t allowed[kTonLength];
    uint32_t wallet_id;
    uint8_t code_hash[32];
    uint8_t code_depth;
    uint8_t flags;
    uint8_t version;
    uint8_t reserved;
} TonTarget;

VG_HOST_DEVICE void ton_data_cell(const uint8_t pub[32], TON_CONSTANT const TonTarget* target, uint8_t data[43])
{
    data[0] = 0;
    data[1] = 81;
    data[2] = data[3] = data[4] = data[5] = 0;
    be32_put(data + 6, target->wallet_id);
    if (target->version == 5) {
        data[2] = 0x80;
        uint8_t carry = 0;
        for (int i = 6; i < 42; ++i) {
            const uint8_t byte = i < 10 ? data[i] : pub[i - 10];
            data[i] = (uint8_t)(carry | (byte >> 1));
            carry = (uint8_t)(byte << 7);
        }
        data[42] = (uint8_t)(carry | 0x20);
    } else {
        VG_UNROLL
        for (int i = 0; i < 32; ++i) {
            data[10 + i] = pub[i];
        }
        data[42] = 0x40;
    }
}

VG_HOST_DEVICE void ton_state_init(const uint8_t data_hash[32], TON_CONSTANT const TonTarget* target, uint8_t state[71])
{
    state[0] = 2;
    state[1] = 1;
    state[2] = 0x34;
    state[3] = 0;
    state[4] = target->code_depth;
    state[5] = state[6] = 0;
    VG_UNROLL
    for (int i = 0; i < 32; ++i) {
        state[7 + i] = target->code_hash[i];
        state[39 + i] = data_hash[i];
    }
}

VG_HOST_DEVICE uint32_t ton_crc16(const uint8_t* bytes, int length)
{
    uint32_t crc = 0;
    for (int i = 0; i < length; ++i) {
        uint32_t x = (crc >> 8) ^ bytes[i];
        x ^= x >> 4;
        crc = ((crc << 8) ^ (x << 12) ^ (x << 5) ^ x) & 0xffffu;
    }
    return crc;
}

VG_HOST_DEVICE void ton_finish_address(uint8_t address[36], uint8_t flags)
{
    address[0] = flags;
    address[1] = 0;
    const uint32_t crc = ton_crc16(address, 34);
    address[34] = (uint8_t)(crc >> 8);
    address[35] = (uint8_t)crc;
}

VG_HOST_DEVICE bool ton_match_public(VG_IN(F25519) point, TON_CONSTANT const TonTarget* target)
{
    uint8_t pub[32], data[43], data_hash[32], state[71], address[36];
    VG_UNROLL
    for (int i = 0; i < 32; ++i) {
        pub[i] = (uint8_t)(point.v[i / 4] >> (8 * (i % 4)));
    }
    ton_data_cell(pub, target, data);
    sha256_oneblock(data, 43, data_hash);
    ton_state_init(data_hash, target, state);
    sha256_hash_bytes(state, 71, address + 2);
    ton_finish_address(address, target->flags);
    for (int i = 0; i < 12; ++i) {
        const uint32_t group = ((uint32_t)address[3 * i] << 16) | ((uint32_t)address[3 * i + 1] << 8) | address[3 * i + 2];
        VG_UNROLL
        for (int j = 0; j < 4; ++j) {
            const uint32_t digit = (group >> (18 - j * 6)) & 63u;
            if (((target->allowed[i * 4 + j] >> digit) & 1u) == 0) {
                return false;
            }
        }
    }
    return true;
}

VG_HOST_DEVICE bool ton_match_key(const uint8_t* seed, VG_ED_TABLE const uint32_t* table, TON_CONSTANT const TonTarget* target)
{
    return ton_match_public(ed25519_public_key(seed, table), target);
}

VG_HOST_DEVICE void ton_match_seeds(VG_GLOBAL const uint8_t* seeds, VG_ED_TABLE const uint32_t* table,
                                    TON_CONSTANT const TonTarget* target, VG_GLOBAL uint8_t* matches, uint32_t count, uint32_t lane)
{
    F25519 pub[kEd25519Batch];
    const uint32_t size = ed25519_public_batch(seeds, table, count, lane, pub);
    for (uint32_t i = 0; i < size; ++i) {
        matches[lane + i * ed25519_key_lanes(count)] = ton_match_public(pub[i], target);
    }
}

#if !defined(__OPENCL_C_VERSION__) || defined(VG_TON_MNEMONIC)
VG_NOINLINE void ton_seed_init(const uint8_t* phrase, uint32_t length, VG_IN(MnemonicParams) params, bool with_password,
                               const uint8_t* label, uint32_t label_size, TonSeedState* state)
{
    uint64_t ipad[8], opad[8], result[8];
    uint8_t entropy[64];
    if (with_password) {
        hmac_sha512_init(phrase, length, ipad, opad);
        hmac_sha512_blocks(ipad, opad, params.blocks, params.block_count, result);
        for (int i = 0; i < 8; ++i) {
            sha_store_be64(entropy + 8 * i, result[i]);
        }
    } else {
        hmac_sha512_oneblock(phrase, length, phrase, 0, entropy);
    }
    hmac_sha512_init(entropy, 64, state->ipad, state->opad);
    uint8_t block[128] = {0};
    for (uint32_t i = 0; i < label_size; ++i) {
        block[i] = label[i];
    }
    block[label_size + 3] = 1;
    block[label_size + 4] = 0x80;
    sha_store_be64(block + 120, ((uint64_t)128 + label_size + 4) * 8);
    uint64_t salt[1][16];
    for (int i = 0; i < 16; ++i) {
        salt[0][i] = sha_load_be64(block + i * 8);
    }
    hmac_sha512_blocks(state->ipad, state->opad, salt, 1, state->u);
    for (int i = 0; i < 8; ++i) {
        state->digest[i] = state->u[i];
    }
#if !defined(__OPENCL_C_VERSION__) && !defined(__CUDA_ARCH__)
    secure_wipe(entropy, sizeof(entropy));
    secure_wipe(ipad, sizeof(ipad));
    secure_wipe(opad, sizeof(opad));
    secure_wipe(result, sizeof(result));
#endif
}

VG_NOINLINE bool ton_check_phrase(const uint8_t* phrase, uint32_t length, VG_IN(MnemonicParams) params, uint32_t stage)
{
    const uint8_t marker[] = "TON fast seed version";
    const uint8_t basic[] = "TON seed version";
    TonSeedState state;
    bool valid;
    if (stage == kTonCheckPassword) {
        ton_seed_init(phrase, length, params, false, marker, sizeof(marker) - 1, &state);
        valid = (state.digest[0] >> 56) == 1;
    } else {
        ton_seed_init(phrase, length, params, false, basic, sizeof(basic) - 1, &state);
        pbkdf2_sha512_update(state.ipad, state.opad, state.u, state.digest, 389);
        valid = (state.digest[0] >> 56) == 0;
        if (params.block_count) {
            const bool passless = valid;
            ton_seed_init(phrase, length, params, true, basic, sizeof(basic) - 1, &state);
            pbkdf2_sha512_update(state.ipad, state.opad, state.u, state.digest, 389);
            valid = !passless && (state.digest[0] >> 56) == 0;
        }
    }
#if !defined(__OPENCL_C_VERSION__) && !defined(__CUDA_ARCH__)
    secure_wipe(&state, sizeof(state));
#endif
    return valid;
}

VG_HOST_DEVICE void ton_wallet_seed_init(const uint8_t* phrase, uint32_t length, VG_IN(MnemonicParams) params, TonSeedState* state)
{
    const uint8_t label[] = "TON default seed";
    ton_seed_init(phrase, length, params, params.block_count != 0, label, sizeof(label) - 1, state);
}

VG_HOST_DEVICE void ton_seed_bytes(const TonSeedState* state, uint8_t seed[32])
{
    for (int i = 0; i < 4; ++i) {
        sha_store_be64(seed + 8 * i, state->digest[i]);
    }
}

VG_HOST_DEVICE void ton_seed_advance(VG_GLOBAL TonSeedState* saved, uint32_t rounds)
{
    TonSeedState state = *saved;
    pbkdf2_sha512_update(state.ipad, state.opad, state.u, state.digest, rounds);
    *saved = state;
}

VG_HOST_DEVICE bool ton_match_mnemonic(VG_GLOBAL const uint8_t* input, VG_ED_TABLE const uint32_t* table,
                                       TON_CONSTANT const TonTarget* target, VG_GLOBAL const MnemonicParams* params,
                                       VG_GLOBAL const char* words, uint32_t stage, VG_GLOBAL TonSeedState* states, size_t i)
{
    uint8_t seed[32];
    if (stage == kTonFinish) {
        const TonSeedState state = states[i];
        ton_seed_bytes(&state, seed);
    } else {
        uint8_t bytes[kTonNativeBytes], phrase[kMnemonicMaxBytes];
        for (uint32_t j = 0; j < params->entropy_len; ++j) {
            bytes[j] = input[i * params->entropy_len + j];
        }
        if (params->entropy_len == kTonNativeBytes) {
            const uint32_t length = mnemonic_from_bits(bytes, 24, words, phrase);
            if (stage != kTonMatch) {
                return ton_check_phrase(phrase, length, *params, stage);
            }
            TonSeedState state;
            ton_wallet_seed_init(phrase, length, *params, &state);
            states[i] = state;
            return false;
        }
        const uint32_t length = mnemonic_build(bytes, params->entropy_len, words, phrase);
        slip10_ed25519_seed(phrase, length, *params, 607, 3, seed);
    }
    return ton_match_key(seed, table, target);
}
#endif

#undef TON_CONSTANT

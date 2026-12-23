#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "keccak.h"
#include "secp256k1.h"
#include "../common/bip39.h"
#endif

VG_HOST_DEVICE bool bip32_master(const uint64_t seed[8], Sc* key, uint8_t chain[32])
{
    uint8_t seed_bytes[64];
    for (int i = 0; i < 8; ++i) {
        sha_store_be64(seed_bytes + 8 * i, seed[i]);
    }
    const uint8_t label[12] = {'B', 'i', 't', 'c', 'o', 'i', 'n', ' ', 's', 'e', 'e', 'd'};
    uint8_t out[64];
    hmac_sha512_oneblock(label, 12u, seed_bytes, 64u, out);
    u256_from_be(key, out);
    if (!sc_is_valid(*key)) {
        return false;
    }
    for (int i = 0; i < 32; ++i) {
        chain[i] = out[32 + i];
    }
    return true;
}

VG_NOINLINE bool bip32_child(Sc* key, uint8_t chain[32], uint32_t index, VG_GLOBAL const Aff* table)
{
    uint8_t data[37];
    if (index >= 0x80000000u) {
        data[0] = 0;
        u256_to_be(*key, data + 1);
    } else {
        Pt point;
        ec_mul_base(&point, *key, table);
        Aff affine;
        if (!pt_to_affine(&affine, point)) {
            return false;
        }
        data[0] = (uint8_t)(2u | (affine.y.v[0] & 1u));
        u256_to_be(affine.x, data + 1);
    }
    be32_put(data + 33, index);
    uint8_t out[64];
    hmac_sha512_oneblock(chain, 32u, data, 37u, out);
    Sc tweak;
    u256_from_be(&tweak, out);
    if (!sc_less_than_order(tweak)) {
        return false;
    }
    Sc child;
    sc_add(&child, tweak, *key);
    if (u256_is_zero(child)) {
        return false;
    }
    *key = child;
    for (int i = 0; i < 32; ++i) {
        chain[i] = out[32 + i];
    }
    return true;
}

VG_HOST_DEVICE bool bip32_derive_eth(const uint64_t seed[8], VG_GLOBAL const Aff* table, Sc* key)
{
    uint8_t chain[32];
    if (!bip32_master(seed, key, chain)) {
        return false;
    }
    if (!bip32_child(key, chain, 0x8000002Cu, table)) {
        return false;
    }
    if (!bip32_child(key, chain, 0x8000003Cu, table)) {
        return false;
    }
    if (!bip32_child(key, chain, 0x80000000u, table)) {
        return false;
    }
    if (!bip32_child(key, chain, 0u, table)) {
        return false;
    }
    return bip32_child(key, chain, 0u, table);
}

VG_HOST_DEVICE bool eth_address_words(VG_IN(Sc) key, VG_GLOBAL const Aff* table, uint32_t words[5])
{
    Pt point;
    ec_mul_base(&point, key, table);
    Aff affine;
    if (!pt_to_affine(&affine, point)) {
        return false;
    }
    keccak_address_words(affine.x, affine.y, words);
    return true;
}

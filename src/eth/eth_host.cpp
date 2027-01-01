#include "eth_host.h"

#include <cstring>

#include "../common/secure.h"

namespace {

struct Tables {
    std::vector<Aff> base;
    std::vector<uint32_t> multiples;
};

uint8_t hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(c - 'a' + 10);
    }
    return static_cast<uint8_t>(c - 'A' + 10);
}

void decode_fixed(const char* hex, uint8_t* out, size_t size)
{
    for (size_t i = 0; i < size; ++i) {
        out[i] = static_cast<uint8_t>((hex_nibble(hex[2 * i]) << 4) | hex_nibble(hex[2 * i + 1]));
    }
}

Tables build_tables()
{
    Tables tables;
    uint8_t gx[32];
    uint8_t gy[32];
    decode_fixed("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", gx, 32);
    decode_fixed("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", gy, 32);
    Aff generator;
    u256_from_be(&generator.x, gx);
    u256_from_be(&generator.y, gy);
    Pt base;
    pt_from_affine(&base, generator);
    const Pt first = base;
    std::vector<Pt> points;
    points.reserve(static_cast<size_t>(kBaseTableSize) + kEthBatch);
    for (int w = 0; w < kBaseWindows; ++w) {
        Pt entry = base;
        for (int j = 0; j < kBaseWindowEntries; ++j) {
            points.push_back(entry);
            pt_add(&entry, entry, base);
        }
        base = entry;
    }
    Pt multiple = first;
    for (int i = 0; i < kEthBatch; ++i) {
        points.push_back(multiple);
        pt_add(&multiple, multiple, first);
    }

    std::vector<Fe> prefix(points.size());
    Fe product = u256_from_u32(1);
    for (size_t i = 0; i < points.size(); ++i) {
        prefix[i] = product;
        fe_mul(&product, product, points[i].z);
    }
    Fe inverse;
    fe_inv(&inverse, product);
    tables.base.resize(kBaseTableSize);
    tables.multiples.resize(kEthBatch * 16);
    for (size_t i = points.size(); i-- > 0;) {
        Fe zi;
        fe_mul(&zi, inverse, prefix[i]);
        fe_mul(&inverse, inverse, points[i].z);
        Aff affine;
        fe_mul(&affine.x, points[i].x, zi);
        fe_mul(&affine.y, points[i].y, zi);
        if (i < kBaseTableSize) {
            tables.base[i] = affine;
        } else {
            auto* dest = tables.multiples.data() + (i - kBaseTableSize) * 16;
            fe_store(dest, affine.x);
            fe_store(dest + 8, affine.y);
        }
    }
    return tables;
}

const Tables& tables()
{
    static const Tables instance = build_tables();
    return instance;
}

uint64_t load_le64(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

void store_le64(uint8_t* p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>(v >> (8 * i));
    }
}

}

const Aff* secp256k1_base_table()
{
    return tables().base.data();
}

const std::vector<uint32_t>& eth_multiples_table()
{
    return tables().multiples;
}

bool eth_key_valid(const uint8_t key[32])
{
    Sc scalar;
    u256_from_be(&scalar, key);
    const bool valid = sc_is_valid(scalar);
    secure_wipe(&scalar, sizeof(scalar));
    return valid;
}

void eth_random_key(uint8_t key[32])
{
    for (;;) {
        secure_random(key, 32);
        if (eth_key_valid(key)) {
            return;
        }
    }
}

void eth_key_add(uint8_t key[32], uint64_t delta)
{
    Sc scalar;
    u256_from_be(&scalar, key);
    Sc addend = u256_from_u32(static_cast<uint32_t>(delta));
    addend.v[1] = static_cast<uint32_t>(delta >> 32);
    sc_add(&scalar, scalar, addend);
    u256_to_be(scalar, key);
    secure_wipe(&scalar, sizeof(scalar));
}

bool eth_public_point(const uint8_t key[32], uint32_t point[16])
{
    Sc scalar;
    u256_from_be(&scalar, key);
    bool ok = sc_is_valid(scalar);
    if (ok) {
        Pt projective;
        ec_mul_base(&projective, scalar, tables().base.data());
        Aff affine;
        ok = pt_to_affine(&affine, projective);
        if (ok) {
            fe_store(point, affine.x);
            fe_store(point + 8, affine.y);
        }
        secure_wipe(&projective, sizeof(projective));
    }
    secure_wipe(&scalar, sizeof(scalar));
    secure_scrub_stack();
    return ok;
}

bool eth_address_from_key(const uint8_t key[32], EthAddress& address)
{
    Sc scalar;
    u256_from_be(&scalar, key);
    uint32_t words[5];
    bool ok = sc_is_valid(scalar) && eth_address_words(scalar, tables().base.data(), words);
    secure_wipe(&scalar, sizeof(scalar));
    secure_scrub_stack();
    if (!ok) {
        return false;
    }
    for (size_t i = 0; i < 5; ++i) {
        address[4 * i] = static_cast<uint8_t>(words[i] >> 24);
        address[4 * i + 1] = static_cast<uint8_t>(words[i] >> 16);
        address[4 * i + 2] = static_cast<uint8_t>(words[i] >> 8);
        address[4 * i + 3] = static_cast<uint8_t>(words[i]);
    }
    return true;
}

void keccak256(const uint8_t* data, size_t size, uint8_t out[32])
{
    constexpr size_t kRate = 136;
    uint64_t state[25] = {};
    size_t offset = 0;
    while (size - offset >= kRate) {
        for (size_t i = 0; i < kRate / 8; ++i) {
            state[i] ^= load_le64(data + offset + 8 * i);
        }
        keccak_f1600(state);
        offset += kRate;
    }
    uint8_t block[kRate] = {};
    if (size > offset) {
        std::memcpy(block, data + offset, size - offset);
    }
    block[size - offset] ^= 0x01;
    block[kRate - 1] ^= 0x80;
    for (size_t i = 0; i < kRate / 8; ++i) {
        state[i] ^= load_le64(block + 8 * i);
    }
    keccak_f1600(state);
    for (size_t i = 0; i < 4; ++i) {
        store_le64(out + 8 * i, state[i]);
    }
    secure_wipe(state, sizeof(state));
    secure_wipe(block, sizeof(block));
}

std::string eth_hex_lower(const uint8_t* data, size_t size)
{
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out.push_back(kDigits[data[i] >> 4]);
        out.push_back(kDigits[data[i] & 15]);
    }
    return out;
}

bool eth_hex_decode(const std::string& text, std::vector<uint8_t>& out)
{
    if (text.size() % 2 != 0) {
        return false;
    }
    out.clear();
    for (size_t i = 0; i < text.size(); i += 2) {
        const char a = text[i];
        const char b = text[i + 1];
        const bool ok_a = (a >= '0' && a <= '9') || (a >= 'a' && a <= 'f') || (a >= 'A' && a <= 'F');
        const bool ok_b = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
        if (!ok_a || !ok_b) {
            return false;
        }
        out.push_back(static_cast<uint8_t>((hex_nibble(a) << 4) | hex_nibble(b)));
    }
    return true;
}

std::string eth_checksum_address(const EthAddress& address)
{
    const std::string lower = eth_hex_lower(address.data(), address.size());
    uint8_t hash[32];
    keccak256(reinterpret_cast<const uint8_t*>(lower.data()), lower.size(), hash);
    std::string out = "0x";
    for (size_t i = 0; i < lower.size(); ++i) {
        char c = lower[i];
        const uint8_t nibble = (i % 2 == 0) ? static_cast<uint8_t>(hash[i / 2] >> 4) : static_cast<uint8_t>(hash[i / 2] & 15);
        if (c >= 'a' && nibble >= 8) {
            c = static_cast<char>(c - 32);
        }
        out.push_back(c);
    }
    return out;
}

EthTarget eth_make_target(const Pattern& pattern, bool case_sensitive)
{
    EthTarget target = EthTarget{};
    target.nibbles = pattern.target;
    if (case_sensitive) {
        for (size_t i = 0; i < pattern.cased.size() && i < 40; ++i) {
            const char c = pattern.cased[i];
            if (c >= 'a' && c <= 'f') {
                target.case_mask |= 1ull << i;
            } else if (c >= 'A' && c <= 'F') {
                target.case_mask |= 1ull << i;
                target.case_upper |= 1ull << i;
            }
        }
    }
    return target;
}

uint32_t eth_case_letters(const EthTarget& target)
{
    uint32_t count = 0;
    for (uint64_t mask = target.case_mask; mask != 0; mask &= mask - 1) {
        ++count;
    }
    return count;
}

bool eth_address_matches(const Pattern& pattern, const EthTarget& target, const EthAddress& address)
{
    if (!pattern_matches(pattern, address)) {
        return false;
    }
    if (target.case_mask == 0) {
        return true;
    }
    const std::string checksum = eth_checksum_address(address);
    for (size_t i = 0; i < 40; ++i) {
        if (((target.case_mask >> i) & 1ull) == 0) {
            continue;
        }
        const bool upper = checksum[2 + i] >= 'A' && checksum[2 + i] <= 'F';
        if (upper != (((target.case_upper >> i) & 1ull) != 0)) {
            return false;
        }
    }
    return true;
}

bool eth_make_mnemonic_params(uint32_t words, const char* passphrase, size_t passphrase_size, const EthTarget& target,
                              EthMnemonicParams& params, std::string& error)
{
    MnemonicParams bip39{};
    if (!bip39_make_params(words, passphrase, passphrase_size, bip39, error)) {
        return false;
    }
    params.entropy_len = bip39.entropy_len;
    params.salt_blocks = bip39.block_count;
    std::memcpy(params.salt, bip39.blocks, sizeof(bip39.blocks));
    params.target = target;
    secure_wipe(&bip39, sizeof(bip39));
    return true;
}

bool eth_mnemonic_derive(const uint8_t* entropy, const EthMnemonicParams& params, SecureString& phrase, uint8_t key[32],
                         EthAddress& address)
{
    uint8_t buffer[kMnemonicMaxBytes];
    const uint32_t length = mnemonic_build(entropy, params.entropy_len, bip39_flat_words().data(), buffer);
    phrase.assign(reinterpret_cast<const char*>(buffer), length);
    uint64_t ipad[8];
    uint64_t opad[8];
    uint64_t seed[8];
    hmac_sha512_init(buffer, length, ipad, opad);
    pbkdf2_sha512_2048(ipad, opad, params.salt, params.salt_blocks, seed);
    Sc scalar;
    const bool derived = bip32_derive_eth(seed, tables().base.data(), &scalar);
    if (derived) {
        u256_to_be(scalar, key);
    }
    secure_wipe(buffer, sizeof(buffer));
    secure_wipe(ipad, sizeof(ipad));
    secure_wipe(opad, sizeof(opad));
    secure_wipe(seed, sizeof(seed));
    secure_wipe(&scalar, sizeof(scalar));
    secure_scrub_stack();
    if (!derived) {
        secure_clear(phrase);
        return false;
    }
    return eth_address_from_key(key, address);
}

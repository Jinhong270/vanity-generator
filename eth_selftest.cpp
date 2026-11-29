#include "eth_selftest.h"

#include <vector>

#include "eth_host.h"
#include "gpu_eth.h"
#include "hash.h"
#include "pattern.h"
#include "secure.h"

namespace {

struct MnemonicVector {
    const char* entropy_hex;
    uint32_t words;
    int passphrase_kind;
    const char* address_hex;
};

const MnemonicVector kMnemonicVectors[] = {
    {"00000000000000000000000000000000", 12, 0, "9858effd232b4033e47d90003d41ec34ecaeda94"},
    {"df9bf37e6fcdf9bf37e6fcdf9bf37e3c", 12, 0, "f39fd6e51aad88f6f4ce6ab8827279cfffb92266"},
    {"0000000000000000000000000000000000000000000000000000000000000000", 24, 0, "f278cf59f82edcf871d630f28ecc8056f25c1cdb"},
    {"00000000000000000000000000000000", 12, 1, "9c32f71d4db8fb9e1a58b0a80df79935e7256fa6"},
    {"000102030405060708090a0b0c0d0e0f", 12, 2, "f05c6ef274e7704a4c723a740494e08d07fafb5b"},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 24, 3, "62240f3e7844535846da028b007247d393fb2899"},
};

struct KeyVector {
    const char* start_hex;
    const char* address_hex;
    uint32_t thread;
    uint32_t step;
};

const KeyVector kKeyVectors[] = {
    {"ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff33", "f39fd6e51aad88f6f4ce6ab8827279cfffb92266", 5, 77},
    {"59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78688b", "70997970c51812dc3a010c7d01b50e0d17dc79c8", 9, 130},
};

std::string make_passphrase(int kind)
{
    if (kind == 1) {
        return "TREZOR";
    }
    if (kind == 2) {
        std::string s;
        for (int i = 0; i < 30; ++i) {
            s += "pass";
        }
        return s;
    }
    if (kind == 3) {
        static const char kAlphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        std::string s;
        for (size_t i = 0; i < 250; ++i) {
            s.push_back(kAlphabet[(i * 7) % 62]);
        }
        return s;
    }
    return std::string();
}

bool fail(std::string& error, const std::string& message)
{
    error = message;
    return false;
}

bool check_hash_primitives(std::string& error)
{
    for (uint32_t length : {0u, 1u, 100u, 111u, 112u, 128u, 215u}) {
        std::vector<uint8_t> data(length);
        for (uint32_t i = 0; i < length; ++i) {
            data[i] = static_cast<uint8_t>(i * 31u + 7u);
        }
        uint8_t mine[64];
        sha512_hash_bytes(data.data(), length, mine);
        const Sha512Digest reference = sha512(data.data(), length);
        for (int i = 0; i < 64; ++i) {
            if (mine[i] != reference[static_cast<size_t>(i)]) {
                return fail(error, "SHA-512 mismatch");
            }
        }
        if (length <= 55) {
            uint8_t short_mine[32];
            sha256_oneblock(data.data(), length, short_mine);
            const Sha256Digest short_reference = sha256(data.data(), length);
            for (int i = 0; i < 32; ++i) {
                if (short_mine[i] != short_reference[static_cast<size_t>(i)]) {
                    return fail(error, "SHA-256 mismatch");
                }
            }
        }
    }
    return true;
}

bool check_keccak(std::string& error)
{
    uint8_t digest[32];
    keccak256(nullptr, 0, digest);
    if (eth_hex_lower(digest, 32) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470") {
        return fail(error, "Keccak-256 mismatch");
    }
    const uint8_t abc[3] = {'a', 'b', 'c'};
    keccak256(abc, 3, digest);
    if (eth_hex_lower(digest, 32) != "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45") {
        return fail(error, "Keccak-256 mismatch");
    }
    return true;
}

bool check_addresses(std::string& error)
{
    struct Item {
        const char* key_hex;
        const char* checksum;
    };
    const Item items[] = {
        {"0000000000000000000000000000000000000000000000000000000000000001", "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"},
        {"0000000000000000000000000000000000000000000000000000000000000002", "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF"},
        {"ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"},
        {"59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"},
    };
    for (const Item& item : items) {
        std::vector<uint8_t> key;
        eth_hex_decode(item.key_hex, key);
        EthAddress address;
        if (!eth_address_from_key(key.data(), address) || eth_checksum_address(address) != item.checksum) {
            return fail(error, std::string("address derivation mismatch for ") + item.checksum);
        }
    }
    const char* checksums[] = {"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                               "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"};
    for (const char* text : checksums) {
        std::vector<uint8_t> raw;
        eth_hex_decode(std::string(text + 2), raw);
        EthAddress address;
        for (size_t i = 0; i < 20; ++i) {
            address[i] = raw[i];
        }
        if (eth_checksum_address(address) != text) {
            return fail(error, "EIP-55 checksum mismatch");
        }
    }
    return true;
}

bool check_mnemonics(std::string& error)
{
    for (const MnemonicVector& vector : kMnemonicVectors) {
        std::vector<uint8_t> entropy;
        eth_hex_decode(vector.entropy_hex, entropy);
        Pattern pattern;
        std::string pattern_error;
        parse_pattern(vector.address_hex, pattern, pattern_error);
        EthMnemonicParams params;
        if (!eth_make_mnemonic_params(vector.words, make_passphrase(vector.passphrase_kind), pattern.target, params, error)) {
            return false;
        }
        std::string phrase;
        uint8_t key[32];
        EthAddress address;
        if (!eth_mnemonic_derive(entropy.data(), params, phrase, key, address) ||
            eth_hex_lower(address.data(), address.size()) != vector.address_hex) {
            secure_wipe(key, sizeof(key));
            return fail(error, std::string("mnemonic derivation mismatch for entropy ") + vector.entropy_hex);
        }
        secure_wipe(key, sizeof(key));
    }
    return true;
}

bool check_key_search(std::string& error)
{
    for (const KeyVector& vector : kKeyVectors) {
        std::vector<uint8_t> start;
        eth_hex_decode(vector.start_hex, start);
        uint32_t point[16];
        if (!eth_public_point(start.data(), point)) {
            return fail(error, "invalid self-test start key");
        }
        Pattern pattern;
        std::string pattern_error;
        parse_pattern(vector.address_hex, pattern, pattern_error);
        if (eth_key_thread(point, 2, eth_multiples_table().data(), pattern.target) != vector.step) {
            return fail(error, "incremental key search mismatch");
        }
    }
    return true;
}

}

bool eth_cpu_self_test(std::string& error)
{
    return check_hash_primitives(error) && check_keccak(error) && check_addresses(error) && check_mnemonics(error) &&
           check_key_search(error);
}

bool eth_gpu_key_self_test(std::string& error)
{
    constexpr uint32_t kThreads = 256;
    for (const KeyVector& vector : kKeyVectors) {
        std::vector<uint32_t> points(static_cast<size_t>(kThreads) * 16);
        for (uint32_t t = 0; t < kThreads; ++t) {
            uint8_t key[32];
            eth_random_key(key);
            eth_public_point(key, &points[static_cast<size_t>(t) * 16]);
            secure_wipe(key, sizeof(key));
        }
        std::vector<uint8_t> start;
        eth_hex_decode(vector.start_hex, start);
        if (!eth_public_point(start.data(), &points[static_cast<size_t>(vector.thread) * 16])) {
            return fail(error, "invalid self-test start key");
        }
        if (!gpu_eth_key_load(0, kThreads, points.data(), error)) {
            return false;
        }
        Pattern pattern;
        std::string pattern_error;
        parse_pattern(vector.address_hex, pattern, pattern_error);
        std::vector<uint32_t> steps;
        if (!gpu_eth_key_run(kThreads, 2, pattern.target, steps, error)) {
            return false;
        }
        for (uint32_t t = 0; t < kThreads; ++t) {
            const uint32_t expected = (t == vector.thread) ? vector.step : 0u;
            if (steps[t] != expected) {
                return fail(error, "the GPU key search kernel returned an unexpected result");
            }
        }
    }
    return true;
}

bool eth_gpu_mnemonic_self_test(std::string& error)
{
    for (const MnemonicVector& vector : kMnemonicVectors) {
        std::vector<uint8_t> known;
        eth_hex_decode(vector.entropy_hex, known);
        const size_t length = known.size();
        std::vector<uint8_t> entropy(3 * length);
        secure_random(entropy.data(), length);
        for (size_t i = 0; i < length; ++i) {
            entropy[length + i] = known[i];
        }
        secure_random(entropy.data() + 2 * length, length);
        Pattern pattern;
        std::string pattern_error;
        parse_pattern(vector.address_hex, pattern, pattern_error);
        EthMnemonicParams params;
        if (!eth_make_mnemonic_params(vector.words, make_passphrase(vector.passphrase_kind), pattern.target, params, error)) {
            return false;
        }
        std::vector<uint32_t> hits;
        uint32_t total = 0;
        if (!gpu_eth_mnemonic_run(entropy.data(), 3, params, hits, total, error)) {
            return false;
        }
        secure_wipe(entropy.data(), entropy.size());
        if (total != 1 || hits.size() != 1 || hits[0] != 1) {
            return fail(error, "the GPU mnemonic kernel returned an unexpected result");
        }
    }
    return true;
}

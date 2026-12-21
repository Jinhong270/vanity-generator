#include "eth_selftest.h"

#include <vector>

#include "../common/hash.h"
#include "../common/pattern.h"
#include "../common/secure.h"
#include "eth_host.h"
#include "../common/gpu_backend.h"

namespace {

struct MnemonicVector {
    const char* entropy_hex;
    uint32_t words;
    int passphrase_kind;
    const char* address_hex;
    const char* checksum;
};

const MnemonicVector kMnemonicVectors[] = {
    {"00000000000000000000000000000000", 12, 0, "9858effd232b4033e47d90003d41ec34ecaeda94", "9858EfFD232B4033E47d90003D41EC34EcaEda94"},
    {"df9bf37e6fcdf9bf37e6fcdf9bf37e3c", 12, 0, "f39fd6e51aad88f6f4ce6ab8827279cfffb92266", "f39Fd6e51aad88F6F4ce6aB8827279cffFb92266"},
    {"0000000000000000000000000000000000000000000000000000000000000000", 24, 0, "f278cf59f82edcf871d630f28ecc8056f25c1cdb",
     "F278cF59F82eDcf871d630F28EcC8056f25C1cdb"},
    {"00000000000000000000000000000000", 12, 1, "9c32f71d4db8fb9e1a58b0a80df79935e7256fa6", "9c32F71D4DB8Fb9e1A58B0a80dF79935e7256FA6"},
    {"000102030405060708090a0b0c0d0e0f", 12, 2, "f05c6ef274e7704a4c723a740494e08d07fafb5b", "f05c6EF274E7704A4C723a740494e08d07FAfB5B"},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 24, 3, "62240f3e7844535846da028b007247d393fb2899",
     "62240f3E7844535846Da028B007247d393fb2899"},
};

struct KeyVector {
    const char* start_hex;
    const char* address_hex;
    const char* checksum;
    uint32_t thread;
    uint32_t step;
};

const KeyVector kKeyVectors[] = {
    {"ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff33", "f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
     "f39Fd6e51aad88F6F4ce6aB8827279cffFb92266", 5, 77},
    {"59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78688b", "70997970c51812dc3a010c7d01b50e0d17dc79c8",
     "70997970C51812dc3A010C7d01b50e0d17dc79C8", 9, 130},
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

EthTarget make_target(const std::string& text, bool case_sensitive)
{
    Pattern pattern;
    std::string ignored;
    parse_pattern(text, pattern, ignored);
    return eth_make_target(pattern, case_sensitive);
}

std::string flip_first_letter(std::string text)
{
    for (char& c : text) {
        if (c >= 'a' && c <= 'f') {
            c = static_cast<char>(c - 32);
            return text;
        }
        if (c >= 'A' && c <= 'F') {
            c = static_cast<char>(c + 32);
            return text;
        }
    }
    return text;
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
    return true;
}

bool check_case_matching(std::string& error)
{
    const char* checksums[] = {"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                               "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
                               "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF",
                               "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"};
    for (const char* text : checksums) {
        std::vector<uint8_t> raw;
        eth_hex_decode(std::string(text + 2), raw);
        EthAddress address;
        uint32_t words[5];
        for (size_t i = 0; i < 20; ++i) {
            address[i] = raw[i];
        }
        for (size_t i = 0; i < 5; ++i) {
            words[i] = (static_cast<uint32_t>(raw[4 * i]) << 24) | (static_cast<uint32_t>(raw[4 * i + 1]) << 16) |
                       (static_cast<uint32_t>(raw[4 * i + 2]) << 8) | static_cast<uint32_t>(raw[4 * i + 3]);
        }
        if (eth_checksum_address(address) != text) {
            return fail(error, "EIP-55 checksum mismatch");
        }
        uint64_t expected_bits = 0;
        for (size_t i = 0; i < 40; ++i) {
            if (text[2 + i] >= 'A' && text[2 + i] <= 'F') {
                expected_bits |= 1ull << i;
            }
        }
        if (eth_checksum_upper_bits(words) != expected_bits) {
            return fail(error, "case matching mismatch");
        }
        const std::string exact = std::string(text + 2);
        const std::string flipped = flip_first_letter(exact);
        Pattern exact_pattern;
        Pattern flipped_pattern;
        std::string ignored;
        parse_pattern(exact, exact_pattern, ignored);
        parse_pattern(flipped, flipped_pattern, ignored);
        const EthTarget exact_cased = eth_make_target(exact_pattern, true);
        const EthTarget flipped_cased = eth_make_target(flipped_pattern, true);
        const EthTarget flipped_loose = eth_make_target(flipped_pattern, false);
        if (!eth_target_hit(words, exact_cased) || eth_target_hit(words, flipped_cased) || !eth_target_hit(words, flipped_loose)) {
            return fail(error, "case matching mismatch");
        }
        if (!eth_address_matches(exact_pattern, exact_cased, address) || eth_address_matches(flipped_pattern, flipped_cased, address) ||
            !eth_address_matches(flipped_pattern, flipped_loose, address)) {
            return fail(error, "case verification mismatch");
        }
    }
    return true;
}

bool check_mnemonics(std::string& error)
{
    for (const MnemonicVector& vector : kMnemonicVectors) {
        std::vector<uint8_t> entropy;
        eth_hex_decode(vector.entropy_hex, entropy);
        EthMnemonicParams params;
        if (!eth_make_mnemonic_params(vector.words, make_passphrase(vector.passphrase_kind), make_target(vector.address_hex, false), params,
                                      error)) {
            return false;
        }
        SecureString phrase;
        uint8_t key[32];
        EthAddress address;
        if (!eth_mnemonic_derive(entropy.data(), params, phrase, key, address) ||
            eth_hex_lower(address.data(), address.size()) != vector.address_hex ||
            eth_checksum_address(address) != std::string("0x") + vector.checksum) {
            secure_wipe(key, sizeof(key));
            secure_wipe(&params, sizeof(params));
            return fail(error, std::string("mnemonic derivation mismatch for entropy ") + vector.entropy_hex);
        }
        secure_wipe(key, sizeof(key));
        secure_wipe(&params, sizeof(params));
    }
    return true;
}

bool check_key_search(std::string& error)
{
    for (const KeyVector& vector : kKeyVectors) {
        std::vector<uint8_t> start;
        eth_hex_decode(vector.start_hex, start);
        for (int pass = 0; pass < 3; ++pass) {
            uint32_t point[16];
            if (!eth_public_point(start.data(), point)) {
                return fail(error, "invalid self-test start key");
            }
            const std::string text = pass == 2 ? flip_first_letter(vector.checksum) : std::string(vector.checksum);
            const uint32_t expected = pass == 2 ? 0u : vector.step;
            const EthTarget target = make_target(pass == 0 ? std::string(vector.address_hex) : text, pass != 0);
            if (eth_key_thread(point, 2, eth_multiples_table().data(), target) != expected) {
                return fail(error, "incremental key search mismatch");
            }
        }
    }
    return true;
}

}

bool eth_cpu_self_test(std::string& error)
{
    return check_hash_primitives(error) && check_keccak(error) && check_addresses(error) && check_case_matching(error) &&
           check_mnemonics(error) && check_key_search(error);
}

bool eth_gpu_key_self_test(GpuBackend& gpu, std::string& error)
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
        for (int pass = 0; pass < 3; ++pass) {
            if (!gpu.load_keys(0, kThreads, points.data(), error)) {
                return false;
            }
            const std::string text = pass == 2 ? flip_first_letter(vector.checksum) : std::string(vector.checksum);
            const uint32_t expected = pass == 2 ? 0u : vector.step;
            const EthTarget target = make_target(pass == 0 ? std::string(vector.address_hex) : text, pass != 0);
            std::vector<uint32_t> steps;
            if (!gpu.run_keys(kThreads, 2, target, steps, error)) {
                return false;
            }
            for (uint32_t t = 0; t < kThreads; ++t) {
                if (steps[t] != (t == vector.thread ? expected : 0u)) {
                    return fail(error, "the GPU key search kernel returned an unexpected result");
                }
            }
        }
    }
    return true;
}

bool eth_gpu_mnemonic_self_test(GpuBackend& gpu, std::string& error)
{
    for (size_t index = 0; index < sizeof(kMnemonicVectors) / sizeof(kMnemonicVectors[0]); ++index) {
        const MnemonicVector& vector = kMnemonicVectors[index];
        std::vector<uint8_t> known;
        eth_hex_decode(vector.entropy_hex, known);
        const size_t length = known.size();
        SecureBytes entropy(3 * length);
        secure_random(entropy.data(), length);
        for (size_t i = 0; i < length; ++i) {
            entropy[length + i] = known[i];
        }
        secure_random(entropy.data() + 2 * length, length);
        const int passes = (index == 0 || index == 5) ? 3 : 1;
        for (int pass = 0; pass < passes; ++pass) {
            const std::string text = pass == 2 ? flip_first_letter(vector.checksum) : std::string(vector.checksum);
            const EthTarget target = make_target(pass == 0 ? std::string(vector.address_hex) : text, pass != 0);
            EthMnemonicParams params;
            if (!eth_make_mnemonic_params(vector.words, make_passphrase(vector.passphrase_kind), target, params, error)) {
                return false;
            }
            std::vector<uint32_t> hits;
            uint32_t total = 0;
            const bool ran = gpu.run_mnemonic(entropy.data(), 3, params, nullptr, hits, total, error);
            secure_wipe(&params, sizeof(params));
            if (!ran) {
                return false;
            }
            const bool expect_hit = pass != 2;
            const bool good = expect_hit ? (total == 1 && hits.size() == 1 && hits[0] == 1) : (total == 0 && hits.empty());
            if (!good) {
                secure_wipe(entropy.data(), entropy.size());
                return fail(error, "the GPU mnemonic kernel returned an unexpected result");
            }
        }
        secure_wipe(entropy.data(), entropy.size());
    }
    secure_scrub_stack();
    return true;
}

#include "tron_selftest.h"

#include <cctype>
#include <vector>

#include "../common/secure.h"
#include "../common/gpu_backend.h"
#include "../common/key_lanes.h"
#include "../eth/eth_selftest.h"
#include "tron_host.h"

namespace {

struct AddressVector {
    const char* address_hex;
    const char* text;
};

const AddressVector kAddressVectors[] = {
    {"7e5f4552091a69125d5dfcb7b8c2659029395bdf", "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC"},
    {"2b5ad5c4795c026514f8317c7a215e218dccd6cf", "TDvSsdrNM5eeXNL3czpa6AxLDHZA9nwe9K"},
    {"f39fd6e51aad88f6f4ce6ab8827279cfffb92266", "TYBNgWfhGuNzdLtjKtxXTfskAhTbMcqbaG"},
    {"a614f803b6fd780986a42c78ec9c7f77e6ded13c", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"},
};

struct MnemonicVector {
    const char* entropy_hex;
    uint32_t words;
    int passphrase_kind;
    const char* text;
};

const MnemonicVector kMnemonicVectors[] = {
    {"00000000000000000000000000000000", 12, 0, "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"},
    {"0000000000000000000000000000000000000000000000000000000000000000", 24, 0, "TEfhiqsW1SdN44DeHrAWVmbyr8ZbvChrtS"},
    {"00000000000000000000000000000000", 12, 1, "TAyDUYP5rcf56xFwrg8cU1qQwvnWpkeapM"},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 24, 2, "TGof6k1yNNcPjGLcNtLHGeucw3R29KQzES"},
};

struct KeyVector {
    const char* start_hex;
    const char* text;
    uint32_t thread;
    uint32_t step;
};

const KeyVector kKeyVectors[] = {
    {"ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff33", "TYBNgWfhGuNzdLtjKtxXTfskAhTbMcqbaG", 5, 77},
    {"59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78680b", "TLEaY8XoqpBmndLsjcfThgdKLN1ssNuUcF", 9, 258},
};

struct Case {
    std::string pattern;
    bool ignore_case;
    bool expected;
};

bool fail(std::string& error, const std::string& message)
{
    error = message;
    return false;
}

std::string make_passphrase(int kind)
{
    if (kind == 1) {
        return "TREZOR";
    }
    if (kind == 2) {
        return std::string(240, 'v');
    }
    return std::string();
}

std::string flip_letter(std::string text)
{
    for (size_t i = 2; i < text.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        const char other = static_cast<char>(std::islower(c) ? std::toupper(c) : std::tolower(c));
        if (other != text[i] && other != 'I' && other != 'O' && other != 'l') {
            text[i] = other;
            break;
        }
    }
    return text;
}

std::vector<Case> make_cases(const std::string& text)
{
    std::string middle(text.size(), '*');
    middle.replace(12, 8, text, 12, 8);
    return {
        {text, false, true},
        {"*" + text.substr(text.size() - 8), false, true},
        {text.substr(0, 8) + "*", false, true},
        {middle, false, true},
        {flip_letter(text), false, false},
        {flip_letter(text), true, true},
    };
}

bool load_address(const std::string& hex, EthAddress& address, uint32_t words[5])
{
    std::vector<uint8_t> raw;
    if (!eth_hex_decode(hex, raw) || raw.size() != address.size()) {
        return false;
    }
    for (size_t i = 0; i < address.size(); ++i) {
        address[i] = raw[i];
    }
    for (size_t i = 0; i < 5; ++i) {
        words[i] = (static_cast<uint32_t>(raw[4 * i]) << 24) | (static_cast<uint32_t>(raw[4 * i + 1]) << 16) |
                   (static_cast<uint32_t>(raw[4 * i + 2]) << 8) | static_cast<uint32_t>(raw[4 * i + 3]);
    }
    return true;
}

bool check_addresses(std::string& error)
{
    for (const AddressVector& vector : kAddressVectors) {
        EthAddress address;
        uint32_t words[5]{};
        if (!load_address(vector.address_hex, address, words) || tron_address_text(address) != vector.text) {
            return fail(error, std::string("TRON address encoding mismatch for ") + vector.text);
        }
        for (const Case& test : make_cases(vector.text)) {
            TronPattern pattern;
            if (!parse_tron_pattern(test.pattern, test.ignore_case, pattern, error)) {
                return false;
            }
            if (address_hit(words, pattern.target) != test.expected || tron_text_matches(pattern, vector.text) != test.expected) {
                return fail(error, std::string("TRON pattern matching mismatch for ") + vector.text);
            }
        }
    }
    TronPattern impossible;
    std::string ignored;
    if (parse_tron_pattern("T1*", false, impossible, ignored)) {
        return fail(error, "an impossible TRON pattern was accepted");
    }
    return true;
}

bool check_mnemonics(std::string& error)
{
    for (const MnemonicVector& vector : kMnemonicVectors) {
        std::vector<uint8_t> entropy;
        eth_hex_decode(vector.entropy_hex, entropy);
        EthMnemonicParams params;
        if (!eth_make_mnemonic_params(vector.words, make_passphrase(vector.passphrase_kind), EthTarget{}, params, error)) {
            return false;
        }
        SecureString phrase;
        uint8_t key[32];
        EthAddress address;
        bool good = tron_mnemonic_derive(entropy.data(), params, phrase, key, address) && tron_address_text(address) == vector.text;
        uint32_t words[5];
        good = good && tron_mnemonic_address(entropy.data(), params, bip39_flat_words().data(), secp256k1_base_table(), words);
        for (size_t i = 0; good && i < address.size(); ++i) {
            good = static_cast<uint8_t>(words[i / 4] >> (24 - 8 * (i % 4))) == address[i];
        }
        secure_wipe(key, sizeof(key));
        secure_wipe(&params, sizeof(params));
        if (!good) {
            return fail(error, std::string("TRON mnemonic derivation mismatch for ") + vector.text);
        }
    }
    return true;
}

bool check_key_search(std::string& error)
{
    for (const KeyVector& vector : kKeyVectors) {
        std::vector<uint8_t> start;
        eth_hex_decode(vector.start_hex, start);
        for (const Case& test : make_cases(vector.text)) {
            uint32_t point[16];
            TronPattern pattern;
            if (!eth_public_point(start.data(), point) || !parse_tron_pattern(test.pattern, test.ignore_case, pattern, error)) {
                return fail(error, "invalid TRON self-test setup");
            }
            const uint32_t expected = test.expected ? vector.step : 0u;
            if (eth_key_thread(point, 2, eth_multiples_table().data(), pattern.target) != expected) {
                return fail(error, "TRON incremental key search mismatch");
            }
        }
    }
    return true;
}

}

bool tron_cpu_self_test(std::string& error)
{
    return eth_cpu_self_test(error) && check_addresses(error) && check_mnemonics(error) && check_key_search(error);
}

bool tron_gpu_key_self_test(GpuBackend& gpu, unsigned threads, std::string& error)
{
    constexpr uint32_t kThreads = 256;
    for (const KeyVector& vector : kKeyVectors) {
        std::vector<uint32_t> points(static_cast<size_t>(kThreads) * 16);
        parallel_lanes(kThreads, threads, [&](size_t t) {
            uint8_t key[32];
            eth_random_key(key);
            eth_public_point(key, &points[t * 16]);
            secure_wipe(key, sizeof(key));
        });
        std::vector<uint8_t> start;
        eth_hex_decode(vector.start_hex, start);
        if (!eth_public_point(start.data(), &points[static_cast<size_t>(vector.thread) * 16])) {
            return fail(error, "invalid self-test start key");
        }
        for (const Case& test : make_cases(vector.text)) {
            TronPattern pattern;
            if (!parse_tron_pattern(test.pattern, test.ignore_case, pattern, error) ||
                !gpu.load_keys(0, kThreads, points.data(), error)) {
                return false;
            }
            std::vector<uint32_t> steps;
            if (!gpu.run_keys(kThreads, 2, pattern.target, steps, error)) {
                return false;
            }
            const uint32_t expected = test.expected ? vector.step : 0u;
            for (uint32_t t = 0; t < kThreads; ++t) {
                if (steps[t] != (t == vector.thread ? expected : 0u)) {
                    return fail(error, "the GPU TRON key search kernel returned an unexpected result");
                }
            }
        }
    }
    return true;
}

bool tron_gpu_mnemonic_self_test(GpuBackend& gpu, std::string& error)
{
    constexpr size_t kVectors = sizeof(kMnemonicVectors) / sizeof(kMnemonicVectors[0]);
    for (size_t index = 0; index < kVectors; ++index) {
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
        const std::vector<Case> cases = make_cases(vector.text);
        const size_t passes = (index == 0 || index == kVectors - 1) ? cases.size() : 1;
        for (size_t pass = 0; pass < passes; ++pass) {
            TronPattern pattern;
            EthMnemonicParams params;
            if (!parse_tron_pattern(cases[pass].pattern, cases[pass].ignore_case, pattern, error) ||
                !eth_make_mnemonic_params(vector.words, make_passphrase(vector.passphrase_kind), EthTarget{}, params, error)) {
                return false;
            }
            std::vector<uint32_t> hits;
            uint32_t total = 0;
            const bool ran = gpu.run_mnemonic(entropy.data(), 3, params, &pattern.target, hits, total, error);
            secure_wipe(&params, sizeof(params));
            if (!ran) {
                return false;
            }
            const bool good = cases[pass].expected ? (total == 1 && hits.size() == 1 && hits[0] == 1) : (total == 0 && hits.empty());
            if (!good) {
                secure_wipe(entropy.data(), entropy.size());
                return fail(error, "the GPU TRON mnemonic kernel returned an unexpected result");
            }
        }
        secure_wipe(entropy.data(), entropy.size());
    }
    secure_scrub_stack();
    return true;
}

#include "ton_selftest.h"

#include <array>
#include <cstring>

#include "ton_host.h"
#include "../common/gpu_backend.h"

namespace {

bool test_key(GpuBackend& gpu, std::string& error)
{
    const Ed25519Seed seed = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    struct Test {
        bool v5, testnet, bounceable;
        const char* address;
    };
    const Test tests[] = {
        {true, false, false, "UQCUp64SJJ505dIdcgHDG1oD8JKMLXpQzu5W6lLFdQGtA8kY"},
        {true, true, true, "kQBlzTcyZhQiECg0bU2xZyOorM5qAU6Kwxu9X76R2XsOnT60"},
        {false, false, true, "EQDNrJfJFisuFBrURjgosqcO_fh2K5foNWPzUr7PkC6Ipopv"},
        {false, true, false, "0QDNrJfJFisuFBrURjgosqcO_fh2K5foNWPzUr7PkC6Ipmwg"}
    };
    std::array<uint8_t, 64> input{};
    std::memcpy(input.data(), seed.data(), seed.size());
    const auto pub = ed25519_derive_public(seed);
    auto check = [&](const TonOptions& options, const char* expected, uint8_t match) {
        TonPattern pattern;
        if (!parse_ton_pattern(options, pattern, error)) {
            return false;
        }
        const auto address = ton_address(pub, pattern.target);
        if (address.friendly != expected || ton_text_matches(pattern, expected) != (match != 0)) {
            error = "CPU TON StateInit, address encoding or pattern check";
            return false;
        }
        std::vector<uint8_t> matches;
        if (!gpu.run_ton(input.data(), 2, pattern.target, matches, error)) {
            return false;
        }
        if (matches != std::vector<uint8_t>{match, 0}) {
            error = "GPU TON key or address check";
            return false;
        }
        return true;
    };
    for (const auto& test : tests) {
        TonOptions options;
        options.v5 = test.v5;
        options.testnet = test.testnet;
        options.bounceable = test.bounceable;
        options.pattern = test.address;
        if (!check(options, test.address, 1)) {
            return false;
        }
    }
    TonOptions options;
    options.pattern = "UQC*8ky";
    if (!check(options, tests[0].address, 0)) {
        return false;
    }
    options.ignore_case = true;
    if (!check(options, tests[0].address, 1)) {
        return false;
    }
    options.pattern = "UQA*8";
    TonPattern pattern;
    if (!parse_ton_pattern(options, pattern, error) || pattern.expected_work != 256) {
        error = "TON prefix and checksum probability";
        return false;
    }
    return true;
}

bool test_mnemonic(GpuBackend& gpu, bool native, std::string& error)
{
    struct Test {
        bool native;
        uint32_t words;
        uint32_t tail;
        std::string password;
        const char* address;
    };
    const Test tests[] = {
        {true, 24, 338, "", "UQCWOnDcjAzqnIC6RWKtxwB3-2_sno2Su1oAWlhihDQQ5PcK"},
        {true, 24, 143209, "test-only", "UQB5viND6rc1bAnczA_O4IkhybOc3TldmYBXsi_ITqGQtAeh"},
        {true, 24, 85037, std::string(255, 'a'), "UQA_HoO4oNMiSRiP9BVGotAl8lX4gRH1pvzsnvBNc4jVxZUc"},
        {false, 12, 0, "", "UQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLtaT"},
        {false, 24, 0, "test-only", "UQBKdtcpFpxSBjD2UOz3BDKFQdofbumFVRV15p2ZRRBPjd68"}
    };
    for (const auto& test : tests) {
        if (test.native != native) {
            continue;
        }
        TonOptions options;
        options.words = test.words;
        options.native = test.native;
        options.passphrase.assign(test.password.data(), test.password.size());
        options.pattern = test.address;
        MnemonicParams params{};
        TonPattern pattern;
        if (!ton_make_params(options, params, error) || !parse_ton_pattern(options, pattern, error)) {
            return false;
        }
        std::array<uint8_t, 2 * kTonNativeBytes> input{};
        be32_put(input.data() + params.entropy_len - 4, test.tail);
        if (!test.native) {
            input[params.entropy_len] = 1;
        }
        TonKey key;
        if (!key.derive(input.data(), &params) || ton_address(ed25519_derive_public(key.seed), pattern.target).friendly != test.address) {
            error = "CPU TON mnemonic derivation";
            return false;
        }
        auto check = [&](uint32_t stage) {
            std::vector<uint8_t> matches;
            if (!gpu.run_ton(input.data(), 2, pattern.target, matches, error, &params, stage)) {
                return false;
            }
            if (matches != std::vector<uint8_t>{1, 0}) {
                error = "GPU TON mnemonic validation or derivation";
                return false;
            }
            return true;
        };
        if ((test.native && !test.password.empty() && !check(kTonCheckPassword)) ||
            (test.native && !check(kTonCheckPhrase)) || !check(kTonMatch)) {
            return false;
        }
    }
    return true;
}

}

bool ton_self_test(GpuBackend& gpu, bool mnemonic, bool native, std::string& error)
{
    return mnemonic ? test_mnemonic(gpu, native, error) : test_key(gpu, error);
}

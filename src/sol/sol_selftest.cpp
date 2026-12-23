#include "sol_selftest.h"

#include <array>
#include <cmath>
#include <cstring>

#include "sol_host.h"
#include "../common/base58.h"
#include "../common/gpu_backend.h"

bool sol_self_test(GpuBackend& gpu, std::string& error)
{
    constexpr Ed25519Seed seeds[] = {
        {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
         0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60},
        {14},
        {99, 1},
    };
    const std::string addresses[] = {
        "FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z",
        "6EavrqVDxDSCoR2CjGs44dFL4SWCDuKLEXuViLiUHRm",
        "13ojzkY4msnWzzmQe6cepw7TDyV5S6AY3SuYyvr6CrLF",
    };
    std::array<uint8_t, sizeof(seeds)> input;
    std::memcpy(input.data(), seeds, sizeof(seeds));
    for (size_t i = 0; i < std::size(seeds); ++i) {
        const auto pub = ed25519_derive_public(seeds[i]);
        if (base58::encode(pub) != addresses[i]) {
            error = "Ed25519 or Base58 known-answer test";
            return false;
        }
        if (i == 0 && sol_keypair_text(seeds[i].data(), pub, false) !=
            "49W385L4rePHy6PAaQUovbD2aacgN4HsKXSMeUzRg4fmwXszN91JuMFrQRj3vMDpZuRF3ZknQBuRBoWQJEfXstMw") {
            error = "Solana keypair encoding";
            return false;
        }
    }
    auto check = [&](const SolOptions& options, const std::vector<uint8_t>& expected) {
        SolPattern pattern;
        std::vector<uint8_t> matches;
        if (!parse_sol_pattern(options, pattern, error) ||
            !gpu.run_sol(input.data(), static_cast<uint32_t>(std::size(seeds)), pattern.target, matches, error)) {
            return false;
        }
        for (size_t i = 0; i < std::size(seeds); ++i) {
            if (sol_text_matches(pattern, addresses[i]) != (expected[i] != 0)) {
                error = "CPU Solana pattern check";
                return false;
            }
        }
        if (matches != expected) {
            error = "GPU Ed25519 or Solana pattern check";
            return false;
        }
        return true;
    };
    SolOptions options;
    for (size_t i = 0; i < std::size(seeds); ++i) {
        options.pattern = addresses[i];
        std::vector<uint8_t> expected(std::size(seeds), 0);
        expected[i] = 1;
        if (!check(options, expected)) {
            return false;
        }
    }
    options.pattern = "fv*96z";
    if (!check(options, {0, 0, 0})) {
        return false;
    }
    options.ignore_case = true;
    if (!check(options, {1, 0, 0})) {
        return false;
    }
    options = SolOptions{};
    options.middle = "4dF";
    if (!check(options, {0, 1, 0})) {
        return false;
    }
    options.middle.clear();
    options.prefix = "1";
    SolPattern pattern;
    if (!parse_sol_pattern(options, pattern, error) || std::abs(pattern.expected_work - 256) > 1e-8) {
        error = "Base58 leading zero probability";
        return false;
    }
    return true;
}

bool sol_mnemonic_self_test(GpuBackend& gpu, std::string& error)
{
    struct Test {
        uint32_t words;
        std::string passphrase;
        std::string address;
    };
    const Test tests[] = {
        {12, "", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"},
        {24, "TREZOR", "FqmSsV7HEX93rzs3pTGAdxhSuvdk1bay6VQQaTPBGuUo"},
        {12, std::string(255, 'a'), "GJv5yQCX6dZBKC4kTDKEecU2HxPqgtBXgdBoxQQki4AT"},
    };
    for (const auto& test : tests) {
        MnemonicParams params{};
        if (!bip39_make_params(test.words, test.passphrase.data(), test.passphrase.size(), params, error)) {
            return false;
        }
        std::array<uint8_t, 64> entropy{};
        entropy[params.entropy_len] = 1;
        const SolKey key(entropy.data(), &params);
        if (base58::encode(ed25519_derive_public(key.seed)) != test.address) {
            error = "CPU BIP39 or SLIP-0010 test";
            return false;
        }
        SolPattern pattern;
        SolOptions options;
        options.pattern = test.address;
        std::vector<uint8_t> matches;
        if (!parse_sol_pattern(options, pattern, error) ||
            !gpu.run_sol(entropy.data(), 2, pattern.target, matches, error, &params)) {
            return false;
        }
        if (matches != std::vector<uint8_t>{1, 0}) {
            error = "GPU BIP39 or SLIP-0010 test";
            return false;
        }
    }
    return true;
}

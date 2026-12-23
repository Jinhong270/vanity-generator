#include "ton_cli.h"

#include <algorithm>
#include <ostream>
#include <thread>

#include "ton_search.h"

bool parse_ton_options(std::vector<std::string>& args, TonOptions& options, std::string& error)
{
    options.threads = std::clamp(std::thread::hardware_concurrency(), 1u, 256u);
    bool wallet_set = false;
    bool scheme_set = false;
    for (size_t i = 1; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg == "--wallet" || arg == "--wallet-version" || arg == "--mnemonic-type") {
            if (i + 1 == args.size() || args[i + 1].empty() || args[i + 1].starts_with("--") || args[i + 1] == "-h") {
                error = "missing value for " + arg;
                return false;
            }
            const auto& value = args[++i];
            if (arg == "--mnemonic-type") {
                if (scheme_set || (value != "ton" && value != "bip39")) {
                    error = "specify --mnemonic-type once, with ton or bip39";
                    return false;
                }
                options.native = value == "ton";
                scheme_set = true;
            } else {
                if (wallet_set || (value != "v5r1" && value != "v4r2" && value != "V5R1" && value != "V4R2")) {
                    error = "specify --wallet once, with v5r1 or v4r2";
                    return false;
                }
                options.v5 = value == "v5r1" || value == "V5R1";
                wallet_set = true;
            }
        } else if (arg == "--bounceable") {
            options.bounceable = true;
        } else if (arg == "--testnet") {
            options.testnet = true;
        } else if (!options.parse_option(args, i, kTonLength - 1, error)) {
            return false;
        }
    }
    if (!options.validate(error)) {
        return false;
    }
    if (options.help) {
        return true;
    }
    if (scheme_set && options.mode != Ed25519Mode::Mnemonic) {
        error = "--mnemonic-type only applies to --mode mnemonic";
        return false;
    }
    if (!scheme_set) {
        options.native = options.words == 24;
    }
    if (options.native && options.words != 24) {
        error = "native TON mnemonics require 24 words. Use --mnemonic-type bip39 for 12 words";
        return false;
    }
    return true;
}

void print_ton_usage(std::ostream& out)
{
    out << "Usage: vanity-generator ton [pattern] [options]\n"
           "\n"
           "Generates TON wallets on workchain 0. Omit the pattern for a random address.\n"
           "Match the 48-character Base64url address, including its tag and checksum.\n"
           "The first two characters are UQ, EQ, 0Q or kQ. The third is A, B, C or D.\n"
           "Plain text matches a prefix. One run of '*' fills the remaining space.\n"
           "Multiple runs must span 48 characters, with one character per '*'.\n"
           "\n"
           "Wallet options:\n"
           "  --wallet <version> v5r1 (default) or v4r2\n"
           "  --bounceable       use EQ instead of UQ on mainnet, kQ instead of 0Q on testnet\n"
           "  --testnet          use testnet, including its V5 wallet ID and test-only flag\n"
           "\n"
           "Choose a pattern or specify literal parts separately:\n"
           "  --pattern <text>   address pattern, also accepted as a positional argument\n"
           "  --prefix <text>    leading characters, including the wallet tag\n"
           "  --middle <text>    middle characters, centered by default\n"
           "  --middle-at <n>    start of the middle part, 0 to 47 (first character is 0)\n"
           "  --suffix <text>    trailing characters, including the checksum\n"
           "                     For values starting with two dashes, use --suffix=-- or --middle=--.\n"
           "  --ignore-case      match letters in either case, preserving the actual address\n"
           "\n"
           "Key and output options:\n"
           "  --mode <mode>      key (default) for a random Ed25519 seed, or mnemonic\n"
           "  --words <n>        24 (default, native TON) or 12 (BIP39) in mnemonic mode\n"
           "  --mnemonic-type <type>  ton (24 words) or bip39 (12 or 24 words, m/44'/607'/0')\n"
           "  --ask-passphrase   prompt twice without echo for the TON password or BIP39 passphrase\n"
           "  --passphrase <t>   up to 255 printable ASCII characters. May appear in shell history.\n"
           "  --threads <n>      CPU workers for verifying matches, 1 to 256, default automatic\n"
           "  --count <n>        number of matching wallets to generate, default 1\n"
           "  --output <file>    append wallet details, private key and any recovery phrase\n"
           "  --keypair <file>   create one new JSON keypair file without the phrase (--count 1)\n"
           "                     Only mnemonic mode allows both files. Both contain plaintext keys.\n"
           "  --hide-secret      omit secrets from the console. Requires --output in mnemonic\n"
           "                     mode and either --output or --keypair in key mode.\n"
           "  --no-gpu-sweep     skip the final CUDA free-memory sweep\n"
           "  --help             show this text\n"
           "\n"
           "Examples:\n"
           "  vanity-generator ton \"UQA*88\" --output ton.secret --hide-secret\n"
           "  vanity-generator ton --wallet v4r2 --bounceable --prefix EQB --keypair ton.keypair.json --hide-secret\n"
           "  vanity-generator ton --mode mnemonic --output recovery.secret --hide-secret\n";
    print_gpu_usage(out);
}

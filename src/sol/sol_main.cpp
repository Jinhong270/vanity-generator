#include "sol_main.h"

#include <iostream>

#include "sol_host.h"
#include "sol_selftest.h"
#include "../common/base58.h"
#include "../common/ed25519_wallet.h"

namespace {

class SolSearch final : public Ed25519Search {
public:
    SolSearch(SolOptions& options, const SolPattern& pattern)
        : Ed25519Search(options, options.mode == SolMode::Mnemonic ? GpuTask::SolMnemonic : GpuTask::SolKey),
          pattern_(pattern)
    {
        config.command = "sol";
        config.mode = options.mode == SolMode::Mnemonic ? "mnemonic" : "Solana Ed25519 keypair";
        config.target = pattern.text;
        config.expected_work = pattern.expected_work;
        config.fixed_digits = pattern.fixed_characters;
        if (options.mode == SolMode::Mnemonic) {
            config.notes.push_back("Solana derivation path m/44'/501'/0'/0'");
        }
    }

private:
    const SolPattern& pattern_;

    bool make_params(MnemonicParams& params, std::string& error) override
    {
        return bip39_make_params(settings_.words, settings_.passphrase.data(), settings_.passphrase.size(), params, error);
    }

    bool self_test(GpuBackend& gpu, std::string& error) const override
    {
        return settings_.mode == SolMode::Mnemonic ? sol_mnemonic_self_test(gpu, error) : sol_self_test(gpu, error);
    }

    bool match(GpuBackend& gpu, Session&, uint8_t* entropy, uint32_t& count, const MnemonicParams* params,
               std::vector<uint8_t>& matches, std::string& error) const override
    {
        return gpu.run_sol(entropy, count, pattern_.target, matches, error, params);
    }

    bool verify(const uint8_t* entropy, const MnemonicParams* params, Ed25519Result& result, std::string& error) const override
    {
        SolKey key(entropy, params);
        const Ed25519Public pub = ed25519_derive_public(key.seed);
        result.address = base58::encode(pub);
        if (!sol_text_matches(pattern_, result.address)) {
            error = "a Solana GPU result failed CPU verification";
            return false;
        }
        if (!key.phrase.empty()) {
            result.details = "path        : m/44'/501'/0'/0'\n";
        }
        if (!settings_.output.empty() || !settings_.hide_secret) {
            result.private_key = sol_keypair_text(key.seed.data(), pub, false);
        }
        if (!settings_.keypair.empty()) {
            result.json = sol_keypair_text(key.seed.data(), pub, true);
        }
        result.phrase = std::move(key.phrase);
        return true;
    }
};

}

int sol_main(std::vector<std::string>& args)
{
    SolOptions options;
    WipeGuard<SecureString> passphrase_guard(options.passphrase);
    std::string error;
    if (!parse_sol_options(args, options, error)) {
        std::cerr << "error: " << error << "\n\n";
        print_sol_usage(std::cerr);
        return 2;
    }
    if (options.help) {
        print_sol_usage(std::cout);
        print_ui_usage(std::cout);
        return 0;
    }
    SolPattern pattern;
    if (!parse_sol_pattern(options, pattern, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }
    return SolSearch(options, pattern).run();
}

#include "ton_main.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iostream>

#include "ton_host.h"
#include "ton_selftest.h"
#include "../common/ed25519_wallet.h"
#include "../common/format.h"

namespace {

class TonSearch final : public Ed25519Search {
public:
    TonSearch(TonOptions& options, const TonPattern& pattern)
        : Ed25519Search(options, options.mode == Ed25519Mode::Mnemonic ? GpuTask::TonMnemonic : GpuTask::TonKey),
          options_(options), pattern_(pattern)
    {
        config.command = "ton";
        config.mode = std::string("TON ") + options.wallet() + " " + options.network() + ", ";
        if (options.mode == Ed25519Mode::Key) {
            config.mode += "Ed25519 keypair";
        } else if (options.native) {
            config.mode += "TON mnemonic";
        } else {
            config.mode += "BIP39 mnemonic";
            config.notes.push_back("TON derivation path m/44'/607'/0'");
        }
        config.target = pattern.text;
        config.expected_work = pattern.expected_work;
        config.fixed_digits = pattern.fixed_characters;
    }

private:
    const TonOptions& options_;
    const TonPattern& pattern_;

    bool make_params(MnemonicParams& params, std::string& error) override
    {
        if (options_.native) {
            inputs_per_address = options_.passphrase_set ? 65536u : 256u;
        }
        return ton_make_params(options_, params, error);
    }

    bool self_test(GpuBackend& gpu, std::string& error) const override
    {
        return ton_self_test(gpu, options_.mode == Ed25519Mode::Mnemonic, options_.native, error);
    }

    bool collect_phrases(GpuBackend& gpu, Session& session, uint8_t* entropy, uint32_t& count, const MnemonicParams* params,
                         std::vector<uint8_t>& matches, std::string& error) const
    {
        constexpr uint32_t kDefaultSeeds = 4096;
        const double wanted = 2.0 * pattern_.expected_work * options_.count;
        const bool long_search = config.ui.duration_seconds == 0 || config.ui.duration_seconds >= 3;
        uint32_t limit = kDefaultSeeds;
        if (gpu.info.nvidia && !params->block_count && long_search && wanted > limit) {
            limit = std::clamp<uint32_t>(gpu.info.key_lanes(256), kDefaultSeeds, kTonMaxSeeds);
        }
        const bool expanded = limit > kDefaultSeeds;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(expanded ? 950 : 350);
        const uint32_t capacity = count;
        const double goal = std::min<double>(expanded ? limit - limit / 32 : limit, wanted);
        uint32_t kept = 0;
        uint32_t batch = capacity;
        do {
            uint8_t* input = entropy + kept * kTonNativeBytes;
            const auto filter = [&](uint32_t stage) {
                if (!gpu.run_ton(input, batch, pattern_.target, matches, error, params, stage)) {
                    return false;
                }
                uint32_t valid = 0;
                for (uint32_t i = 0; i < batch; ++i) {
                    if (matches[i]) {
                        if (valid != i) {
                            std::memcpy(input + valid * kTonNativeBytes, input + i * kTonNativeBytes, kTonNativeBytes);
                        }
                        ++valid;
                    }
                }
                batch = valid;
                return true;
            };
            if (params->block_count && !filter(kTonCheckPassword)) {
                return false;
            }
            if (batch && !filter(kTonCheckPhrase)) {
                return false;
            }
            kept += batch;
            session.wait_if_paused();
            if (!pattern_.fixed_characters || kept >= goal || kept == capacity ||
                stop_requested() || std::chrono::steady_clock::now() >= deadline) {
                break;
            }
            batch = capacity - kept;
            if (expanded) {
                batch = std::min(batch, (limit - kept) * inputs_per_address);
            }
            secure_random(entropy + kept * kTonNativeBytes, batch * kTonNativeBytes);
        } while (true);
        count = std::min(kept, limit);
        return true;
    }

    bool match(GpuBackend& gpu, Session& session, uint8_t* entropy, uint32_t& count, const MnemonicParams* params,
               std::vector<uint8_t>& matches, std::string& error) const override
    {
        if (params && params->entropy_len == kTonNativeBytes) {
            if (!collect_phrases(gpu, session, entropy, count, params, matches, error)) {
                return false;
            }
            if (!count || stop_requested()) {
                count = 0;
                return true;
            }
        }
        const auto stop = [&session] {
            session.wait_if_paused();
            return stop_requested();
        };
        const bool ok = gpu.run_ton(entropy, count, pattern_.target, matches, error, params, kTonMatch, stop);
        if (stop_requested()) {
            count = 0;
        }
        return ok;
    }

    bool verify(const uint8_t* entropy, const MnemonicParams* params, Ed25519Result& result, std::string& error) const override
    {
        TonKey key;
        if (!key.derive(entropy, params)) {
            error = "a TON mnemonic failed CPU validation";
            return false;
        }
        const auto address = ton_address(ed25519_derive_public(key.seed), pattern_.target);
        if (!ton_text_matches(pattern_, address.friendly)) {
            error = "a TON GPU result failed CPU verification";
            return false;
        }
        result.address = address.friendly;
        result.details = "raw address : " + address.raw + "\nwallet      : " + options_.wallet() +
                         "\nnetwork     : " + options_.network() + "\npublic key  : " + address.public_key + "\n";
        if (params) {
            result.details += options_.native ? "derivation  : TON native\n" : "derivation  : BIP39 m/44'/607'/0'\n";
        }
        result.private_key = to_hex_secret(key.seed.data(), key.seed.size(), true);
        result.private_key += address.public_key;
        if (!options_.keypair.empty()) {
            result.json.reserve(512);
            result.json += "{\"wallet\":\"";
            result.json += options_.wallet();
            result.json += "\",\"network\":\"";
            result.json += options_.network();
            result.json += "\",\"address\":\"";
            result.json += address.friendly;
            result.json += "\",\"rawAddress\":\"";
            result.json += address.raw;
            result.json += "\",\"publicKey\":\"";
            result.json += address.public_key;
            result.json += "\",\"secretKey\":\"";
            result.json += result.private_key;
            result.json += "\"}\n";
        }
        result.phrase = std::move(key.phrase);
        return true;
    }
};

}

int ton_main(std::vector<std::string>& args)
{
    TonOptions options;
    WipeGuard<SecureString> passphrase_guard(options.passphrase);
    std::string error;
    if (!parse_ton_options(args, options, error)) {
        std::cerr << "error: " << error << "\n\n";
        print_ton_usage(std::cerr);
        return 2;
    }
    if (options.help) {
        print_ton_usage(std::cout);
        print_ui_usage(std::cout);
        return 0;
    }
    TonPattern pattern;
    if (!parse_ton_pattern(options, pattern, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }
    return TonSearch(options, pattern).run();
}

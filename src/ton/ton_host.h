#pragma once

#include "ton_cli.h"
#include "ton_search.h"
#include "../gpg/ed25519.h"

struct TonPattern {
    TonTarget target{};
    std::string text;
    bool ignore_case = false;
    int fixed_characters = 0;
    double expected_work = 0;
};

struct TonAddress {
    std::string friendly;
    std::string raw;
    std::string public_key;
};

struct TonKey {
    Ed25519Seed seed{};
    SecureString phrase;
    TonKey() = default;
    ~TonKey();
    TonKey(const TonKey&) = delete;
    TonKey& operator=(const TonKey&) = delete;
    bool derive(const uint8_t* entropy, const MnemonicParams* params);
};

bool parse_ton_pattern(const TonOptions& options, TonPattern& pattern, std::string& error);
bool ton_text_matches(const TonPattern& pattern, const std::string& address);
bool ton_make_params(const TonOptions& options, MnemonicParams& params, std::string& error);
TonAddress ton_address(const Ed25519Public& pub, const TonTarget& target);
TonAddress ton_address(const Ed25519Public& pub, const TonOptions& options);

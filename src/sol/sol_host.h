#pragma once

#include <array>
#include <string>

#include "sol_cli.h"
#include "sol_search.h"
#include "../common/secure.h"
#include "../gpg/ed25519.h"

struct SolPattern {
    SolTarget target{};
    std::array<std::string, kSolMaxLength - kSolMinLength + 1> layouts;
    std::string text;
    bool ignore_case = false;
    int fixed_characters = 0;
    double expected_work = 0;
};

bool parse_sol_pattern(const SolOptions& options, SolPattern& pattern, std::string& error);
bool sol_text_matches(const SolPattern& pattern, const std::string& address);
SecureString sol_keypair_text(const uint8_t* seed, const Ed25519Public& pub, bool json);

struct SolKey {
    Ed25519Seed seed{};
    SecureString phrase;
    SolKey(const uint8_t* entropy, const MnemonicParams* params);
    ~SolKey();
    SolKey(const SolKey&) = delete;
    SolKey& operator=(const SolKey&) = delete;
};

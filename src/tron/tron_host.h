#pragma once

#include <cstdint>
#include <string>

#include "tron_search.h"
#include "../common/secure.h"
#include "../eth/eth_host.h"

struct TronPattern {
    std::string text;
    bool ignore_case = false;
    int fixed_characters = 0;
    double expected_work = 0.0;
    TronTarget target{};
};

bool validate_tron_part(const std::string& text, const char* option, bool ignore_case, std::string& error);
bool parse_tron_pattern(const std::string& input, bool ignore_case, TronPattern& out, std::string& error);
std::string tron_address_text(const EthAddress& address);
bool tron_text_matches(const TronPattern& pattern, const std::string& address);
bool tron_mnemonic_derive(const uint8_t* entropy, const EthMnemonicParams& params, SecureString& phrase, uint8_t key[32],
                          EthAddress& address);

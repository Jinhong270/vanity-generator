#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "eth_search.h"
#include "../common/hash.h"
#include "../common/pattern.h"
#include "../common/secure.h"

using EthAddress = Sha1Digest;

constexpr size_t kEthMaxPassphrase = 255;

const Aff* secp256k1_base_table();
const std::vector<uint32_t>& eth_multiples_table();
const std::vector<char>& bip39_flat_words();
bool bip39_words_ok(std::string& error);

bool eth_key_valid(const uint8_t key[32]);
void eth_random_key(uint8_t key[32]);
void eth_key_add(uint8_t key[32], uint64_t delta);
bool eth_public_point(const uint8_t key[32], uint32_t point[16]);
bool eth_address_from_key(const uint8_t key[32], EthAddress& address);

void keccak256(const uint8_t* data, size_t size, uint8_t out[32]);
std::string eth_checksum_address(const EthAddress& address);
std::string eth_hex_lower(const uint8_t* data, size_t size);
bool eth_hex_decode(const std::string& text, std::vector<uint8_t>& out);

EthTarget eth_make_target(const Pattern& pattern, bool case_sensitive);
uint32_t eth_case_letters(const EthTarget& target);
bool eth_address_matches(const Pattern& pattern, const EthTarget& target, const EthAddress& address);

bool eth_make_mnemonic_params(uint32_t words, const char* passphrase, size_t passphrase_size, const EthTarget& target,
                              EthMnemonicParams& params, std::string& error);

template <typename String>
inline bool eth_make_mnemonic_params(uint32_t words, const String& passphrase, const EthTarget& target, EthMnemonicParams& params,
                                     std::string& error)
{
    return eth_make_mnemonic_params(words, passphrase.data(), passphrase.size(), target, params, error);
}
bool eth_mnemonic_derive(const uint8_t* entropy, const EthMnemonicParams& params, SecureString& phrase, uint8_t key[32],
                         EthAddress& address);

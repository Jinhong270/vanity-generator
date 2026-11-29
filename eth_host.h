#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "eth_search.h"
#include "hash.h"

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

bool eth_make_mnemonic_params(uint32_t words, const std::string& passphrase, const Sha1Target& target, EthMnemonicParams& params,
                              std::string& error);
bool eth_mnemonic_derive(const uint8_t* entropy, const EthMnemonicParams& params, std::string& phrase, uint8_t key[32],
                         EthAddress& address);

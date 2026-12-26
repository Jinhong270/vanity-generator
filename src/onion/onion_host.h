#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "../common/secure.h"
#include "../gpg/ed25519.h"
#include "onion_search.h"

struct OnionPattern {
    std::string text;
    int fixed_characters = 0;
    double expected_work = 0.0;
    OnionTarget target{};
};

bool parse_onion_pattern(const std::string& input, OnionPattern& out, std::string& error);
bool onion_text_matches(const OnionPattern& pattern, const std::string& address);

void sha3_256(const uint8_t* data, size_t size, uint8_t out[32]);
std::string onion_address_text(const Ed25519Public& pub);
bool onion_decode_address(const std::string& text, Ed25519Public& pub);

const std::vector<uint32_t>& onion_step_table();
void onion_random_scalar(uint8_t scalar[32]);
void onion_scalar_add(uint8_t scalar[32], uint64_t steps);
bool onion_scalar_valid(const uint8_t scalar[32]);
bool onion_start_point(const uint8_t scalar[32], uint32_t point[16]);
bool onion_public_from_scalar(const uint8_t scalar[32], Ed25519Public& pub);

SecureBytes onion_secret_key_file(const uint8_t scalar[32], const uint8_t prefix[32]);
SecureBytes onion_public_key_file(const Ed25519Public& pub);
bool onion_check_key_files(const SecureString& secret, const SecureString& public_file, Ed25519Public& pub, std::string& error);
bool onion_prepare_output(const std::string& base, std::string& error);
bool onion_save_key(const std::string& base, const std::string& address, const SecureBytes& secret_file, const Ed25519Public& pub,
                    std::string& directory, std::string& error);

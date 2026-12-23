#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

#include "gpu_options.h"
#include "secure.h"

enum class Ed25519Mode { Key, Mnemonic };

struct Ed25519Options {
    std::string pattern;
    std::string prefix;
    std::string middle;
    std::string suffix;
    std::string output;
    std::string keypair;
    int middle_at = -1;
    Ed25519Mode mode = Ed25519Mode::Key;
    uint32_t words = 12;
    bool words_set = false;
    SecureString passphrase;
    bool passphrase_set = false;
    bool ask_passphrase = false;
    bool ignore_case = false;
    bool hide_secret = false;
    bool help = false;
    uint32_t count = 1;
    uint32_t threads = 1;
    GpuOptions gpu;

    bool parse_option(std::vector<std::string>& args, size_t& i, uint32_t last_index, std::string& error);
    bool validate(std::string& error) const;
    bool validate_output(std::string& error) const;
};

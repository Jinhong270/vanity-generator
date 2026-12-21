#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

#include "../common/gpu_options.h"
#include "../common/secure.h"

enum class EthMode { Key, Mnemonic };

struct EthOptions {
    std::string pattern;
    std::string prefix;
    std::string suffix;
    std::string middle;
    int middle_at = -1;
    EthMode mode = EthMode::Key;
    uint32_t words = 12;
    bool words_set = false;
    SecureString passphrase;
    bool passphrase_set = false;
    bool ask_passphrase = false;
    uint32_t count = 1;
    GpuOptions gpu;
    unsigned threads = 0;
    std::string output;
    bool hide_secret = false;
    bool case_sensitive = false;
    bool help = false;
};

bool parse_eth_options(std::vector<std::string>& args, EthOptions& options, std::string& error);
void print_eth_usage(std::ostream& out);

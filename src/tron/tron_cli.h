#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

#include "../common/gpu_options.h"
#include "../common/secure.h"

enum class TronMode { Key, Mnemonic };

struct TronOptions {
    std::string pattern;
    std::string prefix;
    std::string suffix;
    std::string middle;
    int middle_at = -1;
    TronMode mode = TronMode::Key;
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
    bool ignore_case = false;
    bool help = false;
};

bool parse_tron_options(std::vector<std::string>& args, TronOptions& options, std::string& error);
void print_tron_usage(std::ostream& out);

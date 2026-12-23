#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

#include "../common/gpu_options.h"
#include "../common/secure.h"

enum class SolMode { Key, Mnemonic };

struct SolOptions {
    std::string pattern;
    std::string prefix;
    std::string middle;
    std::string suffix;
    std::string output;
    std::string keypair;
    int middle_at = -1;
    SolMode mode = SolMode::Key;
    uint32_t words = 12;
    bool words_set = false;
    SecureString passphrase;
    bool passphrase_set = false;
    bool ask_passphrase = false;
    bool ignore_case = false;
    bool hide_secret = false;
    bool help = false;
    uint32_t count = 1;
    GpuOptions gpu;
};

bool parse_sol_options(std::vector<std::string>& args, SolOptions& options, std::string& error);
void print_sol_usage(std::ostream& out);

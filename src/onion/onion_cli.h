#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

#include "../common/gpu_options.h"

struct OnionOptions {
    std::string pattern;
    std::string prefix;
    std::string suffix;
    std::string middle;
    int middle_at = -1;
    uint32_t count = 1;
    GpuOptions gpu;
    unsigned threads = 0;
    std::string output = "onion-keys";
    bool help = false;
};

bool parse_onion_options(std::vector<std::string>& args, OnionOptions& options, std::string& error);
void print_onion_usage(std::ostream& out);

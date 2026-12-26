#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace benchmark {

struct Case {
    std::string name;
    std::string command;
    std::string part;
    std::string pattern;
    std::string short_pattern;
    int words = 0;
};

struct Options {
    std::vector<Case> cases;
    std::vector<std::filesystem::path> builds;
    std::vector<std::string> backends;
    std::vector<std::string> extra;
    int device = 0;
    int seconds = 10;
    int runs = 1;
    bool force_opencl = true;
    bool latency = false;
    bool csv = false;
    bool help = false;
};

Options parse(const std::vector<std::string>& args, const std::string& command);

}

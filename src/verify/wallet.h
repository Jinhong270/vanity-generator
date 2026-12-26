#pragma once

#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "../common/secure.h"

namespace verification {

struct Options {
    std::string coin;
    std::string input;
    std::string expected;
    SecureString password;
    bool prompt = false;
    bool password_set = false;
    bool visible = false;
    bool show_key = false;

    bool interactive() const
    {
        return (coin == "eth" || coin == "tron") && (input.empty() || input == "key" || input == "mnemonic");
    }
};

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

inline void require(bool valid, const char* problem)
{
    if (!valid) {
        throw Error(problem);
    }
}

using Fields = std::map<std::string_view, std::string_view>;

std::string verify_interactive(Options& options);
std::string verify_record(const std::string& coin, const Fields& fields, const SecureString& password);
std::string verify_solana_pair(const SecureBytes& pair);
std::vector<std::string> verify_file(const Options& options);
std::string verify_onion(const std::string& directory);

}

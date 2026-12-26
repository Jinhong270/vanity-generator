#pragma once

#include <string>

inline std::string ascii_lower(std::string name)
{
    for (char& c : name) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return name;
}

inline std::string canonical_command(const std::string& input)
{
    const auto name = ascii_lower(input);
    if (name == "ethereum") {
        return "eth";
    }
    if (name == "solana") {
        return "sol";
    }
    if (name == "tor") {
        return "onion";
    }
    return name;
}

inline bool is_generator(const std::string& name)
{
    return name == "gpg" || name == "eth" || name == "tron" || name == "sol" || name == "ton" || name == "onion";
}

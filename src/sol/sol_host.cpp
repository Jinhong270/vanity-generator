#include "sol_host.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>

#include "../common/base58.h"

namespace {

bool validate_part(const std::string& text, const char* name, bool ignore_case, std::string& error)
{
    for (size_t i = 0; i < text.size(); ++i) {
        if (base58::digit_mask(text[i], ignore_case) == 0) {
            error = std::string("invalid Solana ") + name + " character " + std::to_string(i + 1) +
                    ". Use Base58 letters and digits (no 0, O, I or l). Wildcards are only allowed in a pattern";
            return false;
        }
    }
    return true;
}

double count_addresses(const SolTarget& target)
{
    double matches = 0;
    for (size_t zeros = 0; zeros <= 32; ++zeros) {
        Ed25519Public first{}, last{};
        if (zeros < 32) {
            first[zeros] = 1;
            std::fill(last.begin() + zeros, last.end(), 255);
        }
        const std::string low = base58::encode(first);
        const std::string high = base58::encode(last);
        for (size_t length = low.size(); length <= high.size(); ++length) {
            const std::string lower = length == low.size() ? low : std::string(zeros, '1') + '2' + std::string(length - zeros - 1, '1');
            const std::string upper = length == high.size() ? high : std::string(zeros, '1') + std::string(length - zeros, 'z');
            matches += base58::matching_count(target.allowed[length - kSolMinLength], lower, upper);
        }
    }
    return matches;
}

}

bool parse_sol_pattern(const SolOptions& options, SolPattern& pattern, std::string& error)
{
    pattern = SolPattern{};
    pattern.ignore_case = options.ignore_case;
    std::string prefix = options.prefix;
    std::string suffix = options.suffix;
    const auto& middle = options.middle;
    const auto& input = options.pattern;
    bool exact_layout = false;
    if (!input.empty()) {
        const size_t first = input.find('*');
        if (first == std::string::npos) {
            prefix = input;
        } else {
            const size_t rest = input.find_first_not_of('*', first);
            exact_layout = input.find('*', rest) != std::string::npos;
            if (exact_layout) {
                if (input.size() < kSolMinLength || input.size() > kSolMaxLength) {
                    error = "a Solana pattern with multiple wildcard groups must span the full address (32 to 44 characters)";
                    return false;
                }
                for (char c : input) {
                    if (c != '*' && base58::digit_mask(c, options.ignore_case) == 0) {
                        error = "invalid Solana pattern. Use Base58 characters and '*' only";
                        return false;
                    }
                }
            } else {
                prefix = input.substr(0, first);
                suffix = rest == std::string::npos ? "" : input.substr(rest);
            }
        }
    }
    if (!validate_part(prefix, "--prefix", options.ignore_case, error) ||
        !validate_part(middle, "--middle", options.ignore_case, error) ||
        !validate_part(suffix, "--suffix", options.ignore_case, error)) {
        return false;
    }
    const size_t fixed = prefix.size() + middle.size() + suffix.size();
    if (fixed > kSolMaxLength) {
        error = "a Solana address has at most 44 Base58 characters";
        return false;
    }
    if (options.middle_at >= 0 && (static_cast<size_t>(options.middle_at) < prefix.size() ||
        options.middle_at + middle.size() + suffix.size() > kSolMaxLength)) {
        error = "--middle-at would overlap another part or exceed the address";
        return false;
    }
    pattern.fixed_characters = exact_layout ? static_cast<int>(input.size() - std::count(input.begin(), input.end(), '*'))
                                            : static_cast<int>(fixed);
    pattern.text = exact_layout ? input : prefix + "*" + suffix;
    if (!middle.empty()) {
        pattern.text += " (middle " + middle + (options.middle_at < 0 ? ", centered)" : " at " + std::to_string(options.middle_at) + ")");
    }
    for (size_t length = kSolMinLength; length <= kSolMaxLength; ++length) {
        const size_t index = length - kSolMinLength;
        auto& layout = pattern.layouts[index];
        if (exact_layout) {
            if (input.size() != length) {
                continue;
            }
            layout = input;
        } else {
            if (fixed > length) {
                continue;
            }
            const size_t limit = length - middle.size() - suffix.size();
            const size_t at = options.middle_at < 0 ? std::clamp((length - middle.size()) / 2, prefix.size(), limit)
                                                   : static_cast<size_t>(options.middle_at);
            if (at > limit) {
                continue;
            }
            layout = prefix + std::string(length - prefix.size() - suffix.size(), '*') + suffix;
            layout.replace(at, middle.size(), middle);
        }
        for (size_t i = 0; i < length; ++i) {
            pattern.target.allowed[index][i] = layout[i] == '*' ? base58::kAnyDigit : base58::digit_mask(layout[i], options.ignore_case);
        }
    }
    const double matches = count_addresses(pattern.target);
    if (matches == 0) {
        error = "the pattern is outside the Base58 range of a 32-byte Solana public key";
        return false;
    }
    pattern.expected_work = std::max(1.0, std::ldexp(1.0, 256) / matches);
    return true;
}

bool sol_text_matches(const SolPattern& pattern, const std::string& address)
{
    if (address.size() < kSolMinLength || address.size() > kSolMaxLength) {
        return false;
    }
    const auto& layout = pattern.layouts[address.size() - kSolMinLength];
    if (layout.size() != address.size()) {
        return false;
    }
    for (size_t i = 0; i < address.size(); ++i) {
        if (layout[i] != '*' && layout[i] != address[i] &&
            !(pattern.ignore_case && std::tolower(layout[i]) == std::tolower(address[i]))) {
            return false;
        }
    }
    return true;
}

SecureString sol_keypair_text(const uint8_t* seed, const Ed25519Public& pub, bool json)
{
    std::array<uint8_t, 64> bytes;
    std::memcpy(bytes.data(), seed, 32);
    std::memcpy(bytes.data() + 32, pub.data(), 32);
    SecureString text;
    if (json) {
        text.resize(bytes.size() * 4 + 2);
        char* p = text.data();
        *p++ = '[';
        for (uint8_t byte : bytes) {
            p = std::to_chars(p, text.data() + text.size(), byte).ptr;
            *p++ = ',';
        }
        p[-1] = ']';
        *p++ = '\n';
        text.resize(p - text.data());
    } else {
        text = base58::encode<SecureString>(bytes);
    }
    secure_wipe(bytes.data(), bytes.size());
    return text;
}

SolKey::SolKey(const uint8_t* entropy, const MnemonicParams* params)
{
    if (!params) {
        std::memcpy(seed.data(), entropy, seed.size());
        return;
    }
    phrase.resize(kMnemonicMaxBytes);
    auto* bytes = reinterpret_cast<uint8_t*>(phrase.data());
    const uint32_t size = mnemonic_build(entropy, params->entropy_len, bip39_flat_words().data(), bytes);
    phrase.resize(size);
    slip10_ed25519_seed(reinterpret_cast<const uint8_t*>(phrase.data()), size, *params, 501, 4, seed.data());
    secure_scrub_stack();
}

SolKey::~SolKey()
{
    secure_wipe(seed.data(), seed.size());
    secure_clear(phrase);
}

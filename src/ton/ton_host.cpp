#include "ton_host.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cctype>
#include <cstring>
#include <string_view>

#include "../common/format.h"
#include "../common/hash.h"

namespace {

constexpr std::string_view kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr std::array<uint8_t, 32> kV5R1Code = {
    0x20, 0x83, 0x4b, 0x7b, 0x72, 0xb1, 0x12, 0x14, 0x7e, 0x1b, 0x2f, 0xb4, 0x57, 0xb8, 0x4e, 0x74,
    0xd1, 0xa3, 0x0f, 0x04, 0xf7, 0x37, 0xd4, 0xf6, 0x2a, 0x66, 0x8e, 0x95, 0x52, 0xd2, 0xb7, 0x2f
};
constexpr std::array<uint8_t, 32> kV4R2Code = {
    0xfe, 0xb5, 0xff, 0x68, 0x20, 0xe2, 0xff, 0x0d, 0x94, 0x83, 0xe7, 0xe0, 0xd6, 0x2c, 0x81, 0x7d,
    0x84, 0x67, 0x89, 0xfb, 0x4a, 0xe5, 0x80, 0xc8, 0x78, 0x86, 0x6d, 0x95, 0x9d, 0xab, 0xd5, 0xc0
};

void set_wallet(const TonOptions& options, TonTarget& target)
{
    target.version = options.v5 ? 5 : 4;
    target.wallet_id = options.v5 ? (options.testnet ? 2147483645u : 2147483409u) : 698983191u;
    target.flags = (options.bounceable ? 0x11 : 0x51) | (options.testnet ? 0x80 : 0);
    target.code_depth = options.v5 ? 6 : 7;
    const auto& hash = options.v5 ? kV5R1Code : kV4R2Code;
    std::copy(hash.begin(), hash.end(), target.code_hash);
}

uint64_t digit_mask(char c, bool ignore_case)
{
    if (c == '*') {
        return UINT64_MAX;
    }
    const size_t digit = kAlphabet.find(c);
    if (digit == std::string_view::npos) {
        return 0;
    }
    uint64_t result = 1ull << digit;
    if (ignore_case && digit < 52) {
        result |= 1ull << ((digit + 26) % 52);
    }
    return result;
}

bool expand_pattern(const TonOptions& options, std::string& text, std::string& error)
{
    constexpr size_t length = kTonLength;
    std::string prefix = options.prefix;
    std::string suffix = options.suffix;
    const auto& middle = options.middle;
    const auto& input = options.pattern;
    if (prefix.find('*') != std::string::npos || middle.find('*') != std::string::npos || suffix.find('*') != std::string::npos) {
        error = "use '*' only in a TON pattern, not in --prefix, --middle or --suffix";
        return false;
    }
    if (!input.empty()) {
        const size_t first = input.find('*');
        if (first == std::string::npos) {
            prefix = input;
        } else {
            const size_t rest = input.find_first_not_of('*', first);
            if (input.find('*', rest) != std::string::npos) {
                if (input.size() != length) {
                    error = "a TON pattern with multiple wildcard groups must span 48 characters";
                    return false;
                }
                text = input;
                return true;
            }
            prefix = input.substr(0, first);
            suffix = rest == std::string::npos ? "" : input.substr(rest);
        }
    }
    if (prefix.size() + middle.size() + suffix.size() > length) {
        error = "a TON address has 48 characters including the two-character tag";
        return false;
    }
    const size_t limit = length - middle.size() - suffix.size();
    const size_t at = options.middle_at < 0 ? std::clamp((length - middle.size()) / 2, prefix.size(), limit)
                                           : static_cast<size_t>(options.middle_at);
    if (at < prefix.size() || at > limit) {
        error = "--middle-at overlaps another part or exceeds the TON address";
        return false;
    }
    text = prefix + std::string(length - prefix.size() - suffix.size(), '*') + suffix;
    text.replace(at, middle.size(), middle);
    return true;
}

using AddressBytes = std::array<uint8_t, 36>;

void set_digit(AddressBytes& address, int index, unsigned digit)
{
    const unsigned bits = digit << (18 - 6 * (index % 4));
    const int base = 3 * (index / 4);
    address[base] |= static_cast<uint8_t>(bits >> 16);
    address[base + 1] |= static_cast<uint8_t>(bits >> 8);
    address[base + 2] |= static_cast<uint8_t>(bits);
}

double address_difficulty(const TonTarget& target)
{
    AddressBytes first{};
    std::array<uint32_t, 16> basis{};
    int free_bits = 0;
    int rank = 0;
    for (int i = 0; i < kTonLength; ++i) {
        const uint64_t mask = target.allowed[i];
        const unsigned digit = std::countr_zero(mask);
        set_digit(first, i, digit);
        const int choices = std::popcount(mask);
        const int bits = std::countr_zero(static_cast<unsigned>(choices));
        free_bits += bits;
        for (int j = 0; j < bits && rank < 16; ++j) {
            AddressBytes delta{};
            set_digit(delta, i, choices == 2 ? digit ^ (63 - std::countl_zero(mask)) : 1u << j);
            uint32_t crc = ton_crc16(delta.data(), 36);
            while (crc) {
                auto& pivot = basis[std::countr_zero(crc)];
                if (!pivot) {
                    pivot = crc;
                    ++rank;
                    break;
                }
                crc ^= pivot;
            }
        }
    }
    uint32_t remainder = ton_crc16(first.data(), 36);
    while (remainder) {
        const uint32_t pivot = basis[std::countr_zero(remainder)];
        if (!pivot) {
            return 0;
        }
        remainder ^= pivot;
    }
    return std::ldexp(1.0, 256 - free_bits + rank);
}

}

bool parse_ton_pattern(const TonOptions& options, TonPattern& pattern, std::string& error)
{
    pattern = TonPattern{};
    pattern.ignore_case = options.ignore_case;
    set_wallet(options, pattern.target);
    if (!expand_pattern(options, pattern.text, error)) {
        return false;
    }
    for (int i = 0; i < kTonLength; ++i) {
        auto& mask = pattern.target.allowed[i];
        mask = digit_mask(pattern.text[i], options.ignore_case);
        if (!mask) {
            error = "invalid TON character at position " + std::to_string(i) + ". Use Base64url letters, digits, '-' or '_'";
            return false;
        }
        if (i < 2) {
            const char tag = options.prefix_tag()[i];
            mask &= digit_mask(tag, false);
            if (!mask) {
                error = std::string("this TON address starts with ") + options.prefix_tag() +
                        ". Select UQ (default), EQ (--bounceable), 0Q (--testnet) or kQ (--testnet --bounceable)";
                return false;
            }
            pattern.text[i] = tag;
        } else {
            if (i == 2) {
                mask &= 0xfull;
                if (!mask) {
                    error = "the third character of a TON workchain 0 address must be A, B, C or D";
                    return false;
                }
            }
            if (pattern.text[i] != '*') {
                ++pattern.fixed_characters;
            }
        }
    }
    pattern.expected_work = address_difficulty(pattern.target);
    if (!pattern.expected_work) {
        error = "no TON address with this pattern has a valid CRC16 checksum";
        return false;
    }
    return true;
}

bool ton_text_matches(const TonPattern& pattern, const std::string& address)
{
    if (address.size() != kTonLength) {
        return false;
    }
    for (int i = 0; i < kTonLength; ++i) {
        const char c = pattern.text[i];
        if (c != '*' && c != address[i] &&
            !(pattern.ignore_case && std::tolower(c) == std::tolower(address[i]))) {
            return false;
        }
    }
    return true;
}

TonAddress ton_address(const Ed25519Public& pub, const TonTarget& target)
{
    uint8_t data[43], state[71];
    ton_data_cell(pub.data(), &target, data);
    const auto data_hash = sha256(data, sizeof(data));
    ton_state_init(data_hash.data(), &target, state);
    const auto account = sha256(state, sizeof(state));
    AddressBytes bytes{};
    std::copy(account.begin(), account.end(), bytes.begin() + 2);
    ton_finish_address(bytes.data(), target.flags);
    TonAddress result;
    result.raw = "0:" + to_hex(account.data(), account.size(), true);
    result.public_key = to_hex(pub.data(), pub.size(), true);
    result.friendly.reserve(kTonLength);
    uint32_t buffer = 0;
    int bits = 0;
    for (uint8_t byte : bytes) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            result.friendly += kAlphabet[(buffer >> bits) & 63];
        }
    }
    return result;
}

TonAddress ton_address(const Ed25519Public& pub, const TonOptions& options)
{
    TonTarget target{};
    set_wallet(options, target);
    return ton_address(pub, target);
}

bool ton_make_params(const TonOptions& options, MnemonicParams& params, std::string& error)
{
    const auto& pass = options.passphrase;
    if (!options.native) {
        return bip39_make_params(options.words, pass.data(), pass.size(), params, error);
    }
    if (options.words != 24) {
        error = "native TON mnemonics require 24 words";
        return false;
    }
    if (!validate_passphrase(pass.data(), pass.size(), error)) {
        return false;
    }
    params = MnemonicParams{};
    params.entropy_len = kTonNativeBytes;
    return pass.empty() || prepare_hmac_message(reinterpret_cast<const uint8_t*>(pass.data()), pass.size(), params, error);
}

bool TonKey::derive(const uint8_t* entropy, const MnemonicParams* params)
{
    if (!params) {
        std::memcpy(seed.data(), entropy, seed.size());
        return true;
    }
    phrase.resize(kMnemonicMaxBytes);
    auto* bytes = reinterpret_cast<uint8_t*>(phrase.data());
    const auto* words = bip39_flat_words().data();
    bool valid = true;
    if (params->entropy_len == kTonNativeBytes) {
        const uint32_t size = mnemonic_from_bits(entropy, 24, words, bytes);
        valid = (!params->block_count || ton_check_phrase(bytes, size, *params, kTonCheckPassword)) &&
                ton_check_phrase(bytes, size, *params, kTonCheckPhrase);
        if (valid) {
            TonSeedState state;
            ton_wallet_seed_init(bytes, size, *params, &state);
            pbkdf2_sha512_update(state.ipad, state.opad, state.u, state.digest, kTonSeedRounds - 1);
            ton_seed_bytes(&state, seed.data());
            secure_wipe(&state, sizeof(state));
        }
        phrase.resize(size);
    } else {
        const uint32_t size = mnemonic_build(entropy, params->entropy_len, words, bytes);
        slip10_ed25519_seed(bytes, size, *params, 607, 3, seed.data());
        phrase.resize(size);
    }
    secure_scrub_stack();
    return valid;
}

TonKey::~TonKey()
{
    secure_wipe(seed.data(), seed.size());
    secure_clear(phrase);
}

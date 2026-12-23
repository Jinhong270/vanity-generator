#pragma once

#include <array>
#include <cctype>
#include <cstring>

#include "secure.h"

namespace base58 {

constexpr char kAlphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
constexpr uint32_t kBase = 58;
constexpr uint64_t kAnyDigit = (1ull << kBase) - 1;

inline int digit_of(char c)
{
    const char* found = c != '\0' ? std::strchr(kAlphabet, c) : nullptr;
    return found != nullptr ? static_cast<int>(found - kAlphabet) : -1;
}

inline uint64_t digit_mask(char c, bool ignore_case)
{
    uint64_t mask = 0;
    const int exact = digit_of(c);
    if (exact >= 0) {
        mask |= 1ull << exact;
    }
    if (ignore_case) {
        const unsigned char u = static_cast<unsigned char>(c);
        const int other = digit_of(static_cast<char>(std::islower(u) ? std::toupper(u) : std::tolower(u)));
        if (other >= 0) {
            mask |= 1ull << other;
        }
    }
    return mask;
}

template <typename String = std::string, size_t N>
String encode(const std::array<uint8_t, N>& data)
{
    std::array<uint8_t, N * 138 / 100 + 1> digits{};
    size_t used = 0;
    for (uint8_t byte : data) {
        uint32_t carry = byte;
        for (size_t i = 0; i < used; ++i) {
            carry += digits[i] * 256u;
            digits[i] = static_cast<uint8_t>(carry % kBase);
            carry /= kBase;
        }
        while (carry != 0) {
            digits[used++] = static_cast<uint8_t>(carry % kBase);
            carry /= kBase;
        }
    }
    String out;
    out.reserve(digits.size());
    for (size_t i = 0; i < N && data[i] == 0; ++i) {
        out.push_back(kAlphabet[0]);
    }
    while (used > 0) {
        out.push_back(kAlphabet[digits[--used]]);
    }
    secure_wipe(digits.data(), digits.size());
    return out;
}

inline double matching_count(const uint64_t* allowed, const std::string& low, const std::string& high)
{
    double counts[2][2] = {{1.0, 1.0}, {1.0, 1.0}};
    for (int i = static_cast<int>(low.size()) - 1; i >= 0; --i) {
        double next[2][2];
        for (int at_low = 0; at_low < 2; ++at_low) {
            for (int at_high = 0; at_high < 2; ++at_high) {
                const int from = at_low != 0 ? digit_of(low[i]) : 0;
                const int to = at_high != 0 ? digit_of(high[i]) : static_cast<int>(kBase) - 1;
                double sum = 0.0;
                for (int d = from; d <= to; ++d) {
                    if (((allowed[i] >> d) & 1ull) != 0ull) {
                        sum += counts[at_low != 0 && d == from][at_high != 0 && d == to];
                    }
                }
                next[at_low][at_high] = sum;
            }
        }
        std::memcpy(counts, next, sizeof(counts));
    }
    return counts[1][1];
}

}

#include "tron_host.h"

#include <array>
#include <cctype>
#include <cstring>
#include <vector>

#include "../common/hash.h"

namespace {

constexpr char kAlphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
constexpr uint32_t kBase = 58;
constexpr uint64_t kAnyDigit = (1ull << kBase) - 1;

using Wide = std::array<uint32_t, 7>;

int digit_of(char c)
{
    const char* found = c != '\0' ? std::strchr(kAlphabet, c) : nullptr;
    return found != nullptr ? static_cast<int>(found - kAlphabet) : -1;
}

uint64_t digit_mask(char c, bool ignore_case)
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

std::string character_error(const char* field, size_t index, char c)
{
    std::string message = std::string("TRON ") + field + " character " + std::to_string(index + 1);
    if (c == '*') {
        return message + " is '*'. Use wildcards in a pattern such as \"TX*88\" and literal Base58 characters in " + field;
    }
    if (c == ' ') {
        return message + " is a space. Remove spaces from " + field;
    }
    if (c >= '!' && c <= '~') {
        message += std::string(" ('") + c + "')";
    }
    return message + " is invalid. Use Base58 letters and digits (no 0, O, I or l)";
}

std::string base58_encode(const uint8_t* data, size_t size)
{
    std::vector<uint32_t> digits;
    for (size_t i = 0; i < size; ++i) {
        uint32_t carry = data[i];
        for (uint32_t& digit : digits) {
            carry += digit * 256u;
            digit = carry % kBase;
            carry /= kBase;
        }
        while (carry != 0) {
            digits.push_back(carry % kBase);
            carry /= kBase;
        }
    }
    std::string out;
    for (size_t i = 0; i < size && data[i] == 0; ++i) {
        out.push_back(kAlphabet[0]);
    }
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
        out.push_back(kAlphabet[*it]);
    }
    return out;
}

Wide value_of(const std::string& text)
{
    Wide value{};
    for (char c : text) {
        uint64_t carry = static_cast<uint64_t>(digit_of(c));
        for (uint32_t& limb : value) {
            carry += static_cast<uint64_t>(limb) * kBase;
            limb = static_cast<uint32_t>(carry);
            carry >>= 32;
        }
    }
    return value;
}

bool range_of(const std::string& prefix, TronRange& range)
{
    const size_t rest = static_cast<size_t>(kTronLength) - prefix.size();
    const Wide low = value_of(prefix + std::string(rest, kAlphabet[0]));
    const Wide high = value_of(prefix + std::string(rest, kAlphabet[kBase - 1]));
    if (high[6] < kTronVersion || low[6] > kTronVersion) {
        return false;
    }
    for (int i = 0; i < 5; ++i) {
        range.low[i] = low[6] < kTronVersion ? 0u : low[5 - i];
        range.high[i] = high[6] > kTronVersion ? 0xFFFFFFFFu : high[5 - i];
    }
    return true;
}

void build_ranges(const std::string& text, TronTarget& target)
{
    std::vector<std::string> prefixes{std::string(1, 'T')};
    for (int i = 1; i < kTronLength && text[i] != '*'; ++i) {
        std::vector<std::string> longer;
        for (const std::string& prefix : prefixes) {
            for (uint32_t d = 0; d < kBase; ++d) {
                TronRange range;
                if (((target.allowed[i] >> d) & 1ull) != 0ull && range_of(prefix + kAlphabet[d], range)) {
                    longer.push_back(prefix + kAlphabet[d]);
                }
            }
        }
        if (longer.empty() || longer.size() > kTronMaxRanges) {
            break;
        }
        prefixes.swap(longer);
    }
    target.range_count = 0;
    for (const std::string& prefix : prefixes) {
        TronRange range;
        if (range_of(prefix, range)) {
            target.ranges[target.range_count++] = range;
        }
    }
}

double matching_share(const uint64_t* allowed, const std::string& low, const std::string& high)
{
    double share[2][2] = {{1.0, 1.0}, {1.0, 1.0}};
    for (int i = kTronLength - 1; i >= 0; --i) {
        double next[2][2];
        for (int at_low = 0; at_low < 2; ++at_low) {
            for (int at_high = 0; at_high < 2; ++at_high) {
                const int from = at_low != 0 ? digit_of(low[i]) : 0;
                const int to = at_high != 0 ? digit_of(high[i]) : static_cast<int>(kBase) - 1;
                double sum = 0.0;
                for (int d = from; d <= to; ++d) {
                    if (((allowed[i] >> d) & 1ull) != 0ull) {
                        sum += share[at_low != 0 && d == from][at_high != 0 && d == to];
                    }
                }
                next[at_low][at_high] = sum / static_cast<double>(kBase);
            }
        }
        std::memcpy(share, next, sizeof(share));
    }
    return share[1][1];
}

}

std::string tron_address_text(const EthAddress& address)
{
    std::array<uint8_t, 25> data{};
    data[0] = static_cast<uint8_t>(kTronVersion);
    std::memcpy(data.data() + 1, address.data(), address.size());
    const Sha256Digest first = sha256(data.data(), 21);
    const Sha256Digest second = sha256(first.data(), first.size());
    std::memcpy(data.data() + 21, second.data(), 4);
    return base58_encode(data.data(), data.size());
}

bool validate_tron_part(const std::string& text, const char* option, bool ignore_case, std::string& error)
{
    for (size_t i = 0; i < text.size(); ++i) {
        if (digit_mask(text[i], ignore_case) == 0) {
            error = character_error(option, i, text[i]);
            return false;
        }
    }
    return true;
}

bool parse_tron_pattern(const std::string& input, bool ignore_case, TronPattern& out, std::string& error)
{
    std::string text;
    size_t runs = 0;
    for (size_t i = 0; i < input.size(); ++i) {
        const char c = input[i];
        if (c == ' ') {
            continue;
        }
        if (c == '*') {
            if (text.empty() || text.back() != '*') {
                ++runs;
            }
        } else if (digit_mask(c, ignore_case) == 0) {
            error = character_error("pattern", i, c);
            return false;
        }
        text.push_back(c);
    }
    if (text.empty()) {
        error = "the TRON pattern is empty. Try \"TAbc*\" or \"*8888\"";
        return false;
    }
    constexpr size_t kLength = kTronLength;
    if (runs == 1) {
        const size_t first = text.find('*');
        const size_t last = text.find_last_of('*');
        const size_t fixed = text.size() - (last - first + 1);
        if (fixed > kLength) {
            error = "the TRON pattern fixes " + std::to_string(fixed) + " characters. An address has 34 including the leading T";
            return false;
        }
        text = text.substr(0, first) + std::string(kLength - fixed, '*') + text.substr(last + 1);
    } else if (text.size() != kLength) {
        error = "the TRON pattern has " + std::to_string(text.size()) + " characters. ";
        error += runs == 0 ? "Without '*' it must have exactly 34. Use \"TAbc*\" for a prefix or \"*8888\" for a suffix"
                           : "With multiple '*' groups it must have exactly 34. Use --prefix, --middle and --suffix for automatic spacing";
        return false;
    }
    if (text[0] != '*' && (digit_mask(text[0], ignore_case) & digit_mask('T', false)) == 0) {
        error = std::string("the first character of a TRON address must be 'T' (got '") + text[0] +
                "'). Include T in the prefix, for example --prefix TAbc";
        return false;
    }
    text[0] = 'T';

    out = TronPattern{};
    out.text = text;
    out.ignore_case = ignore_case;
    TronTarget& target = out.target;
    target.allowed[0] = digit_mask('T', false);
    for (int i = 1; i < kTronLength; ++i) {
        if (text[i] == '*') {
            target.allowed[i] = kAnyDigit;
            continue;
        }
        target.allowed[i] = digit_mask(text[i], ignore_case);
        ++out.fixed_characters;
        if (target.first_fixed == 0) {
            target.first_fixed = static_cast<uint32_t>(i);
        }
    }
    if (out.fixed_characters == 0) {
        error = "every TRON address starts with 'T'. Fix at least one more character, for example --prefix TA or --suffix 88";
        return false;
    }

    EthAddress lowest{};
    EthAddress highest{};
    highest.fill(0xFF);
    const std::string low = tron_address_text(lowest);
    const std::string high = tron_address_text(highest);
    std::array<uint64_t, kTronLength> anything;
    anything.fill(kAnyDigit);
    const double share = matching_share(target.allowed, low, high);
    if (share <= 0.0) {
        const int first = digit_of(low[1]);
        const int last = digit_of(high[1]);
        const std::string allowed(kAlphabet + first, kAlphabet + last + 1);
        const bool upper_allowed = allowed.find(static_cast<char>(std::toupper(text[1]))) != std::string::npos;
        if (text[1] != '*' && allowed.find(text[1]) == std::string::npos && !(ignore_case && upper_allowed)) {
            error = std::string("invalid second TRON character '") + text[1] + "' after T. Choose one of " + allowed;
            if (upper_allowed) {
                error += " or use --ignore-case";
            }
        } else {
            const size_t length = text.find('*');
            error = "TRON prefix '" + text.substr(0, length) + "' is outside the Base58 range '" + low.substr(0, length) +
                    "' to '" + high.substr(0, length) + "'. Shorten the prefix or try --prefix TX";
        }
        return false;
    }
    out.expected_work = matching_share(anything.data(), low, high) / share;
    build_ranges(text, target);
    return true;
}

bool tron_text_matches(const TronPattern& pattern, const std::string& address)
{
    if (address.size() != pattern.text.size()) {
        return false;
    }
    for (size_t i = 0; i < address.size(); ++i) {
        const char wanted = pattern.text[i];
        if (wanted == '*' || wanted == address[i]) {
            continue;
        }
        if (!pattern.ignore_case ||
            std::tolower(static_cast<unsigned char>(wanted)) != std::tolower(static_cast<unsigned char>(address[i]))) {
            return false;
        }
    }
    return true;
}

bool tron_mnemonic_derive(const uint8_t* entropy, const EthMnemonicParams& params, SecureString& phrase, uint8_t key[32],
                          EthAddress& address)
{
    uint8_t buffer[kMnemonicMaxBytes];
    const uint32_t length = mnemonic_build(entropy, params.entropy_len, bip39_flat_words().data(), buffer);
    phrase.assign(reinterpret_cast<const char*>(buffer), length);
    uint64_t ipad[8];
    uint64_t opad[8];
    uint64_t seed[8];
    hmac_sha512_init(buffer, length, ipad, opad);
    pbkdf2_sha512_2048(ipad, opad, params.salt, params.salt_blocks, seed);
    Sc scalar;
    const bool derived = tron_derive_key(seed, secp256k1_base_table(), &scalar);
    if (derived) {
        u256_to_be(scalar, key);
    }
    secure_wipe(buffer, sizeof(buffer));
    secure_wipe(ipad, sizeof(ipad));
    secure_wipe(opad, sizeof(opad));
    secure_wipe(seed, sizeof(seed));
    secure_wipe(&scalar, sizeof(scalar));
    secure_scrub_stack();
    if (!derived) {
        secure_clear(phrase);
        return false;
    }
    return eth_address_from_key(key, address);
}

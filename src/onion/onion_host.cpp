#include "onion_host.h"

#include <cctype>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <system_error>

#include "../common/format.h"

namespace {

constexpr char kAlphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
constexpr char kChecksumLabel[] = ".onion checksum";
constexpr size_t kChecksumLabelSize = 15;
constexpr char kSecretHeader[32] = "== ed25519v1-secret: type0 ==";
constexpr char kPublicHeader[32] = "== ed25519v1-public: type0 ==";

int base32_value(char c)
{
    if (c >= 'a' && c <= 'z') {
        return c - 'a';
    }
    if (c >= '2' && c <= '7') {
        return c - '2' + 26;
    }
    return -1;
}

uint64_t load_le64(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

void store_le64(uint8_t* p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>(v >> (8 * i));
    }
}

F25519 field_from_bytes(const uint8_t* bytes)
{
    F25519 r;
    for (int i = 0; i < 8; ++i) {
        r.v[i] = static_cast<uint32_t>(bytes[4 * i]) | (static_cast<uint32_t>(bytes[4 * i + 1]) << 8) |
                 (static_cast<uint32_t>(bytes[4 * i + 2]) << 16) | (static_cast<uint32_t>(bytes[4 * i + 3]) << 24);
    }
    return r;
}

F25519 edwards_d()
{
    F25519 d;
    d.v[0] = 0x135978A3u;
    d.v[1] = 0x75EB4DCAu;
    d.v[2] = 0x4141D8ABu;
    d.v[3] = 0x00700A4Du;
    d.v[4] = 0x7779E898u;
    d.v[5] = 0x8CC74079u;
    d.v[6] = 0x2B6FFE73u;
    d.v[7] = 0x52036CEEu;
    return d;
}

int count_bits(uint32_t x)
{
    int n = 0;
    while (x != 0u) {
        x &= x - 1u;
        ++n;
    }
    return n;
}

std::string join_path(const std::string& base, const std::string& name)
{
    if (base.empty()) {
        return name;
    }
    if (base.back() == '/' || base.back() == std::filesystem::path::preferred_separator) {
        return base + name;
    }
    return base + "/" + name;
}

void checksum_bytes(const Ed25519Public& pub, uint8_t out[2])
{
    uint8_t input[kChecksumLabelSize + 32 + 1];
    std::memcpy(input, kChecksumLabel, kChecksumLabelSize);
    std::memcpy(input + kChecksumLabelSize, pub.data(), 32);
    input[kChecksumLabelSize + 32] = static_cast<uint8_t>(kOnionVersion);
    uint8_t digest[32];
    sha3_256(input, sizeof(input), digest);
    out[0] = digest[0];
    out[1] = digest[1];
}

}

bool parse_onion_pattern(const std::string& input, OnionPattern& out, std::string& error)
{
    std::string text;
    for (char c : input) {
        if (c == ' ') {
            continue;
        }
        text.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    const std::string domain = ".onion";
    if (text.size() >= domain.size() && text.compare(text.size() - domain.size(), domain.size(), domain) == 0) {
        text.erase(text.size() - domain.size());
    }
    if (text.empty()) {
        error = "the pattern is empty";
        return false;
    }
    size_t runs = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '*') {
            if (i == 0 || text[i - 1] != '*') {
                ++runs;
            }
        } else if (base32_value(text[i]) < 0) {
            error = "the pattern may only contain the characters a-z, 2-7 and '*' (an onion address never contains 0, 1, 8 or 9)";
            return false;
        }
    }
    constexpr size_t kLength = kOnionLength;
    if (runs == 1) {
        const size_t first = text.find('*');
        const size_t last = text.find_last_of('*');
        const size_t fixed = text.size() - (last - first + 1);
        if (fixed > kLength) {
            error = "the pattern has more than 56 fixed characters";
            return false;
        }
        text = text.substr(0, first) + std::string(kLength - fixed, '*') + text.substr(last + 1);
    } else if (text.size() != kLength) {
        error = runs == 0 ? "a pattern without '*' must be exactly 56 characters; use 'abc*' for a prefix or '*aad' for a suffix"
                          : "a pattern with several '*' groups must be exactly 56 characters long";
        return false;
    }
    if (text[kLength - 1] != '*' && text[kLength - 1] != 'd') {
        error = "every v3 onion address ends with the letter d, so a pattern that fixes the last character has to end with d";
        return false;
    }
    if (text[kLength - 2] != '*' && std::strchr("aiqy", text[kLength - 2]) == nullptr) {
        error = "every v3 onion address ends with ad, id, qd or yd, so the second to last character has to be a, i, q or y";
        return false;
    }

    out = OnionPattern{};
    out.text = text;
    for (size_t i = 0; i < kLength; ++i) {
        if (text[i] == '*') {
            continue;
        }
        if (i != kLength - 1) {
            ++out.fixed_characters;
        }
        const uint32_t value = static_cast<uint32_t>(base32_value(text[i]));
        for (int k = 0; k < 5; ++k) {
            const int bit = 5 * static_cast<int>(i) + k;
            const uint32_t b = (value >> (4 - k)) & 1u;
            if (bit < 256) {
                const int byte = bit / 8;
                const int shift = 8 * (byte % 4) + 7 - bit % 8;
                out.target.mask[byte / 4] |= 1u << shift;
                out.target.value[byte / 4] |= b << shift;
            } else if (bit < 272) {
                const int shift = 271 - bit;
                out.target.check_mask |= 1u << shift;
                out.target.check_value |= b << shift;
            }
        }
    }
    if (out.fixed_characters == 0) {
        error = "the pattern must fix at least one character besides the final 'd'";
        return false;
    }
    int bits = count_bits(out.target.check_mask);
    for (int i = 0; i < 8; ++i) {
        bits += count_bits(out.target.mask[i]);
    }
    out.expected_work = std::ldexp(1.0, bits);
    return true;
}

bool onion_text_matches(const OnionPattern& pattern, const std::string& address)
{
    if (address.size() != pattern.text.size()) {
        return false;
    }
    for (size_t i = 0; i < address.size(); ++i) {
        if (pattern.text[i] != '*' && pattern.text[i] != address[i]) {
            return false;
        }
    }
    return true;
}

void sha3_256(const uint8_t* data, size_t size, uint8_t out[32])
{
    constexpr size_t kRate = 136;
    uint64_t state[25] = {};
    size_t offset = 0;
    while (size - offset >= kRate) {
        for (size_t i = 0; i < kRate / 8; ++i) {
            state[i] ^= load_le64(data + offset + 8 * i);
        }
        keccak_f1600(state);
        offset += kRate;
    }
    uint8_t block[kRate] = {};
    if (size > offset) {
        std::memcpy(block, data + offset, size - offset);
    }
    block[size - offset] ^= 0x06;
    block[kRate - 1] ^= 0x80;
    for (size_t i = 0; i < kRate / 8; ++i) {
        state[i] ^= load_le64(block + 8 * i);
    }
    keccak_f1600(state);
    for (size_t i = 0; i < 4; ++i) {
        store_le64(out + 8 * i, state[i]);
    }
    secure_wipe(state, sizeof(state));
    secure_wipe(block, sizeof(block));
}

std::string onion_address_text(const Ed25519Public& pub)
{
    uint8_t data[35];
    std::memcpy(data, pub.data(), 32);
    checksum_bytes(pub, data + 32);
    data[34] = static_cast<uint8_t>(kOnionVersion);
    std::string out;
    out.reserve(kOnionLength);
    uint64_t buffer = 0;
    int bits = 0;
    for (uint8_t byte : data) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            out.push_back(kAlphabet[(buffer >> (bits - 5)) & 31u]);
            bits -= 5;
        }
    }
    return out;
}

bool onion_decode_address(const std::string& text, Ed25519Public& pub)
{
    std::string name;
    for (char c : text) {
        name.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    const std::string domain = ".onion";
    if (name.size() >= domain.size() && name.compare(name.size() - domain.size(), domain.size(), domain) == 0) {
        name.erase(name.size() - domain.size());
    }
    if (name.size() != static_cast<size_t>(kOnionLength)) {
        return false;
    }
    uint8_t data[35] = {};
    uint64_t buffer = 0;
    int bits = 0;
    size_t count = 0;
    for (char c : name) {
        const int value = base32_value(c);
        if (value < 0) {
            return false;
        }
        buffer = (buffer << 5) | static_cast<uint64_t>(value);
        bits += 5;
        if (bits >= 8) {
            data[count++] = static_cast<uint8_t>(buffer >> (bits - 8));
            bits -= 8;
        }
    }
    if (data[34] != kOnionVersion) {
        return false;
    }
    Ed25519Public candidate;
    std::memcpy(candidate.data(), data, 32);
    uint8_t check[2];
    checksum_bytes(candidate, check);
    if (check[0] != data[32] || check[1] != data[33]) {
        return false;
    }
    pub = candidate;
    return true;
}

const std::vector<uint32_t>& onion_step_table()
{
    static const std::vector<uint32_t> table = [] {
        std::vector<uint32_t> words(static_cast<size_t>(kOnionTableWords));
        const F25519 d = edwards_d();
        ed25519_warm_up();
        for (int i = 0; i <= kOnionHalf; ++i) {
            const uint64_t multiple = i < kOnionHalf ? static_cast<uint64_t>(i + 1) : static_cast<uint64_t>(kOnionBatch);
            uint8_t scalar[32] = {};
            store_le64(scalar, multiple * 8u);
            uint8_t x[32];
            uint8_t y[32];
            ed25519_scalar_point(scalar, x, y);
            const F25519 fx = field_from_bytes(x);
            const F25519 fy = field_from_bytes(y);
            F25519 t;
            f25519_mul(&t, fx, fy);
            f25519_mul(&t, t, d);
            f25519_store(&words[static_cast<size_t>(kOnionStepWords * i)], fx);
            f25519_store(&words[static_cast<size_t>(kOnionStepWords * i + 8)], fy);
            f25519_store(&words[static_cast<size_t>(kOnionStepWords * i + 16)], t);
        }
        return words;
    }();
    return table;
}

void onion_random_scalar(uint8_t scalar[32])
{
    secure_random(scalar, 32);
    scalar[0] = static_cast<uint8_t>(scalar[0] & 248u);
    scalar[31] = static_cast<uint8_t>((scalar[31] & 63u) | 64u);
}

void onion_scalar_add(uint8_t scalar[32], uint64_t steps)
{
    uint8_t delta[32] = {};
    store_le64(delta, steps << 3);
    store_le64(delta + 8, steps >> 61);
    uint32_t carry = 0;
    for (int i = 0; i < 32; ++i) {
        carry += static_cast<uint32_t>(scalar[i]) + delta[i];
        scalar[i] = static_cast<uint8_t>(carry);
        carry >>= 8;
    }
}

bool onion_scalar_valid(const uint8_t scalar[32])
{
    return (scalar[0] & 7u) == 0u && (scalar[31] & 0xC0u) == 0x40u;
}

bool onion_start_point(const uint8_t scalar[32], uint32_t point[16])
{
    if (!onion_scalar_valid(scalar)) {
        return false;
    }
    uint8_t start[32];
    std::memcpy(start, scalar, 32);
    onion_scalar_add(start, static_cast<uint64_t>(kOnionHalf + 1));
    const bool ok = onion_scalar_valid(start);
    if (ok) {
        uint8_t x[32];
        uint8_t y[32];
        ed25519_scalar_point(start, x, y);
        f25519_store(point, field_from_bytes(x));
        f25519_store(point + 8, field_from_bytes(y));
    }
    secure_wipe(start, sizeof(start));
    return ok;
}

bool onion_public_from_scalar(const uint8_t scalar[32], Ed25519Public& pub)
{
    if (!onion_scalar_valid(scalar)) {
        return false;
    }
    uint8_t x[32];
    ed25519_scalar_point(scalar, x, pub.data());
    pub[31] = static_cast<uint8_t>(pub[31] | ((x[0] & 1u) << 7));
    return true;
}

SecureBytes onion_secret_key_file(const uint8_t scalar[32], const uint8_t prefix[32])
{
    SecureBytes out;
    out.reserve(96);
    out.insert(out.end(), kSecretHeader, kSecretHeader + 32);
    out.insert(out.end(), scalar, scalar + 32);
    out.insert(out.end(), prefix, prefix + 32);
    return out;
}

SecureBytes onion_public_key_file(const Ed25519Public& pub)
{
    SecureBytes out;
    out.reserve(64);
    out.insert(out.end(), kPublicHeader, kPublicHeader + 32);
    out.insert(out.end(), pub.begin(), pub.end());
    return out;
}

bool onion_check_key_files(const SecureString& secret, const SecureString& public_file, Ed25519Public& pub, std::string& error)
{
    if (secret.size() != sizeof(kSecretHeader) + 64 || public_file.size() != sizeof(kPublicHeader) + 32 ||
        std::memcmp(secret.data(), kSecretHeader, sizeof(kSecretHeader)) != 0 ||
        std::memcmp(public_file.data(), kPublicHeader, sizeof(kPublicHeader)) != 0) {
        error = "invalid Tor key file size or header";
        return false;
    }
    const auto* scalar = reinterpret_cast<const uint8_t*>(secret.data() + sizeof(kSecretHeader));
    if (!onion_public_from_scalar(scalar, pub)) {
        error = "invalid Tor secret scalar";
        return false;
    }
    if (std::memcmp(public_file.data() + sizeof(kPublicHeader), pub.data(), pub.size()) != 0) {
        error = "the Tor public key does not belong to the secret key";
        return false;
    }
    return true;
}

bool onion_prepare_output(const std::string& base, std::string& error)
{
    if (!create_private_directory(base, false, error)) {
        return false;
    }
    uint8_t nonce[16];
    secure_random(nonce, sizeof(nonce));
    const std::string probe = join_path(base, ".write-test-" + to_hex(nonce, sizeof(nonce)));
    if (!create_private_file(probe, "x", 1, error)) {
        error = "cannot write to the output directory";
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::remove(std::filesystem::path(std::u8string(probe.begin(), probe.end())), ec)) {
        error = "cannot remove the write test file from the output directory";
        return false;
    }
    return true;
}

bool onion_save_key(const std::string& base, const std::string& address, const SecureBytes& secret_file, const Ed25519Public& pub,
                    std::string& directory, std::string& error)
{
    directory = join_path(base, address + ".onion");
    if (!create_private_directory(directory, true, error)) {
        return false;
    }
    const SecureBytes public_file = onion_public_key_file(pub);
    const std::string hostname = address + ".onion\n";
    const std::string secret_path = join_path(directory, "hs_ed25519_secret_key");
    const std::string public_path = join_path(directory, "hs_ed25519_public_key");
    const std::string hostname_path = join_path(directory, "hostname");
    return create_private_file(secret_path, reinterpret_cast<const char*>(secret_file.data()), secret_file.size(), error) &&
           create_private_file(public_path, reinterpret_cast<const char*>(public_file.data()), public_file.size(), error) &&
           create_private_file(hostname_path, hostname.data(), hostname.size(), error);
}

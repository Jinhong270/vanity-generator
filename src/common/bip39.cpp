#include "bip39.h"

#include <cstring>

#include "format.h"
#include "hash.h"
#include "../eth/bip39_words.h"

const std::vector<char>& bip39_flat_words()
{
    static const std::vector<char> table = [] {
        std::vector<char> result(static_cast<size_t>(kWordCount) * kWordSlot, 0);
        uint32_t index = 0;
        size_t column = 0;
        for (const char* p = bip39_word_blob(); *p != '\0'; ++p) {
            if (*p == '\n') {
                ++index;
                column = 0;
                continue;
            }
            if (index < kWordCount && column < kWordSlot) {
                result[static_cast<size_t>(index) * kWordSlot + column] = *p;
                ++column;
            }
        }
        return result;
    }();
    return table;
}

bool bip39_words_ok(std::string& error)
{
    const char* blob = bip39_word_blob();
    const size_t size = std::strlen(blob);
    uint32_t lines = 0;
    for (size_t i = 0; i < size; ++i) {
        if (blob[i] == '\n') {
            ++lines;
        }
    }
    if (lines != kWordCount) {
        error = "the embedded BIP39 word list does not contain 2048 words";
        return false;
    }
    const Sha256Digest digest = sha256(reinterpret_cast<const uint8_t*>(blob), size);
    if (to_hex(digest.data(), digest.size()) != "2F5EED53A4727B4BF8880D8F3F199EFC90E58503646D9FF8EFF3A2ED3B24DBDA") {
        error = "the embedded BIP39 word list does not match the official list";
        return false;
    }
    return true;
}

bool bip39_make_params(uint32_t words, const char* passphrase, size_t passphrase_size, Bip39Params& params, std::string& error)
{
    constexpr size_t kMaxPassphrase = 255;
    if (words != 12 && words != 24) {
        error = "the mnemonic length must be 12 or 24 words";
        return false;
    }
    if (passphrase_size > kMaxPassphrase) {
        error = "the passphrase must not be longer than " + std::to_string(kMaxPassphrase) + " characters";
        return false;
    }
    for (size_t i = 0; i < passphrase_size; ++i) {
        const unsigned char c = static_cast<unsigned char>(passphrase[i]);
        if (c < 0x20 || c > 0x7E) {
            error = "the passphrase may only contain printable ASCII characters (other text would need Unicode NFKD normalization, which is not implemented, and could give a different wallet in other software)";
            return false;
        }
    }
    params = Bip39Params{};
    params.entropy_len = words == 12 ? 16u : 32u;
    SecureBytes message;
    message.reserve(512);
    const std::string label = "mnemonic";
    message.insert(message.end(), label.begin(), label.end());
    message.insert(message.end(), passphrase, passphrase + passphrase_size);
    message.push_back(0);
    message.push_back(0);
    message.push_back(0);
    message.push_back(1);
    const uint64_t total_bits = (128ull + message.size()) * 8ull;
    message.push_back(0x80);
    while ((message.size() + 16) % 128 != 0) {
        message.push_back(0);
    }
    for (int i = 0; i < 8; ++i) {
        message.push_back(0);
    }
    for (int i = 7; i >= 0; --i) {
        message.push_back(static_cast<uint8_t>(total_bits >> (8 * i)));
    }
    params.salt_blocks = static_cast<uint32_t>(message.size() / 128);
    if (params.salt_blocks > kBip39MaxSaltBlocks) {
        error = "the passphrase is too long";
        secure_wipe(&params, sizeof(params));
        return false;
    }
    for (uint32_t b = 0; b < params.salt_blocks; ++b) {
        for (int i = 0; i < 16; ++i) {
            params.salt[b][i] = sha_load_be64(&message[static_cast<size_t>(b) * 128 + static_cast<size_t>(8 * i)]);
        }
    }
    secure_wipe(message.data(), message.size());
    secure_scrub_stack();
    return true;
}

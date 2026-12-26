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

bool validate_passphrase(const char* passphrase, size_t passphrase_size, std::string& error)
{
    constexpr size_t kMaxPassphrase = 255;
    if (passphrase_size > kMaxPassphrase) {
        error = "the passphrase must not be longer than " + std::to_string(kMaxPassphrase) + " characters";
        return false;
    }
    for (size_t i = 0; i < passphrase_size; ++i) {
        const unsigned char c = static_cast<unsigned char>(passphrase[i]);
        if (c < 0x20 || c > 0x7E) {
            error = "the passphrase may only contain printable ASCII characters";
            return false;
        }
    }
    return true;
}

bool bip39_make_params(uint32_t words, const char* passphrase, size_t passphrase_size, MnemonicParams& params, std::string& error)
{
    if (words < 12 || words > 24 || words % 3 != 0) {
        error = "the mnemonic length must be 12, 15, 18, 21 or 24 words";
        return false;
    }
    if (!validate_passphrase(passphrase, passphrase_size, error)) {
        return false;
    }
    params = MnemonicParams{};
    params.entropy_len = words / 3u * 4u;
    SecureBytes message;
    message.reserve(512);
    const std::string label = "mnemonic";
    message.insert(message.end(), label.begin(), label.end());
    message.insert(message.end(), passphrase, passphrase + passphrase_size);
    message.push_back(0);
    message.push_back(0);
    message.push_back(0);
    message.push_back(1);
    return prepare_hmac_message(message.data(), message.size(), params, error);
}

bool prepare_hmac_message(const uint8_t* data, size_t size, MnemonicParams& params, std::string& error)
{
    if (size > sizeof(params.blocks) - 17) {
        error = "the passphrase is too long";
        secure_wipe(&params, sizeof(params));
        return false;
    }
    params.block_count = static_cast<uint32_t>((size + 17 + 127) / 128);
    SecureBytes message(params.block_count * 128);
    std::memcpy(message.data(), data, size);
    message[size] = 0x80;
    sha_store_be64(message.data() + message.size() - 8, (128ull + size) * 8);
    for (uint32_t b = 0; b < params.block_count; ++b) {
        for (int i = 0; i < 16; ++i) {
            params.blocks[b][i] = sha_load_be64(&message[static_cast<size_t>(b) * 128 + static_cast<size_t>(8 * i)]);
        }
    }
    secure_wipe(message.data(), message.size());
    secure_scrub_stack();
    return true;
}

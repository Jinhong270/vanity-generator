#include "wallet.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <iostream>

#include "../common/base58.h"
#include "../common/console.h"
#include "../common/format.h"
#include "../common/term.h"
#include "../eth/bip39_words.h"
#include "../sol/sol_host.h"
#include "../ton/ton_host.h"
#include "../tron/tron_host.h"

namespace verification {
namespace {

const char* path_for(const std::string& coin)
{
    return coin == "eth" ? "m/44'/60'/0'/0/0" : "m/44'/195'/0'/0/0";
}

void decode_hex(std::string_view text, SecureBytes& bytes)
{
    require(text.size() == bytes.size() * 2, "incorrect private key length");
    for (auto& byte : bytes) {
        const auto end = text.data() + 2;
        const auto parsed = std::from_chars(text.data(), end, byte, 16);
        require(parsed.ec == std::errc{} && parsed.ptr == end, "invalid hexadecimal private key");
        text.remove_prefix(2);
    }
}

void decode_key(std::string_view text, SecureBytes& key)
{
    if (text.starts_with("0x") || text.starts_with("0X")) {
        text.remove_prefix(2);
    }
    decode_hex(text, key);
    require(eth_key_valid(key.data()), "invalid secp256k1 private key");
}

void decode_base58(std::string_view text, SecureBytes& pair)
{
    require(text.size() >= 64 && text.size() <= 88, "invalid Solana keypair length");
    size_t leading = 0;
    while (text.starts_with('1')) {
        ++leading;
        text.remove_prefix(1);
    }
    for (char c : text) {
        int carry = base58::digit_of(c);
        require(carry >= 0, "invalid Base58 keypair");
        for (auto it = pair.rbegin(); it != pair.rend(); ++it) {
            carry += *it * 58;
            *it = static_cast<uint8_t>(carry);
            carry >>= 8;
        }
        require(!carry, "Solana keypair exceeds 64 bytes");
    }
    const auto first = std::find_if(pair.begin(), pair.end(), [](uint8_t b) { return b != 0; });
    require(static_cast<size_t>(first - pair.begin()) == leading, "expected a Base58 keypair of 64 bytes");
}

bool same_key(const uint8_t* first, const uint8_t* second)
{
    unsigned difference = 0;
    for (size_t i = 0; i < 32; ++i) {
        difference |= first[i] ^ second[i];
    }
    return difference == 0;
}

struct Phrase {
    SecureBytes bits = SecureBytes(33);
    uint32_t words = 0;

    Phrase(std::string_view text, bool native = false)
    {
        static const auto dictionary = [] {
            std::array<std::string_view, kWordCount> result;
            std::string_view blob(bip39_word_blob());
            for (auto& word : result) {
                word = blob.substr(0, blob.find('\n'));
                blob.remove_prefix(word.size() + 1);
            }
            return result;
        }();
        size_t offset = 0;
        while (!text.empty()) {
            require(words < 24, "too many mnemonic words");
            const auto end = text.find(' ');
            const auto word = text.substr(0, end);
            const auto it = std::lower_bound(dictionary.begin(), dictionary.end(), word);
            require(it != dictionary.end() && *it == word, "invalid mnemonic word");
            const auto index = static_cast<unsigned>(it - dictionary.begin());
            for (int bit = 10; bit >= 0; --bit, ++offset) {
                bits[offset / 8] |= static_cast<uint8_t>(((index >> bit) & 1) << (7 - offset % 8));
            }
            ++words;
            if (end == text.npos) {
                break;
            }
            text.remove_prefix(end + 1);
        }
        if (native) {
            require(words == 24, "native TON phrases must have 24 words");
            return;
        }
        require(words >= 12 && words % 3 == 0, "expected 12, 15, 18, 21 or 24 BIP39 words");
        const size_t size = words / 3 * 4;
        auto digest = sha256(bits.data(), size);
        const bool valid = ((digest[0] ^ bits[size]) >> (8 - words / 3)) == 0;
        secure_wipe(digest.data(), digest.size());
        require(valid, "incorrect BIP39 checksum");
    }
};

std::string address_text(const std::string& coin, const EthAddress& address)
{
    return coin == "eth" ? eth_checksum_address(address) : tron_address_text(address);
}

std::string derive_address(const std::string& coin, const Phrase& phrase, const SecureString& password, SecureBytes& key)
{
    std::string error;
    std::vector<EthMnemonicParams, SecureAllocator<EthMnemonicParams>> params(1);
    if (!eth_make_mnemonic_params(phrase.words, password, EthTarget{}, params.front(), error)) {
        throw Error(error);
    }
    SecureString rebuilt;
    WipeGuard guard(rebuilt);
    EthAddress address;
    const auto derive = coin == "eth" ? eth_mnemonic_derive : tron_mnemonic_derive;
    require(derive(phrase.bits.data(), params.front(), rebuilt, key.data(), address), "could not derive the private key");
    return address_text(coin, address);
}

std::string verify_key(const std::string& coin, const SecureBytes& key)
{
    EthAddress address;
    require(eth_address_from_key(key.data(), address), "invalid private key");
    return address_text(coin, address);
}

std::string verify_secp256k1(const std::string& coin, const Fields& fields, const SecureString& password)
{
    SecureBytes saved(32);
    decode_key(fields.at("private key"), saved);
    if (!fields.contains("mnemonic")) {
        require(fields.at("mode") == "private key", "invalid private key mode");
        return verify_key(coin, saved);
    }
    const Phrase phrase(fields.at("mnemonic"));
    const auto mode = "mnemonic, " + std::to_string(phrase.words) + " words, " +
                      (fields.contains("passphrase") ? "with passphrase" : "no passphrase");
    require(fields.at("mode") == mode && fields.at("path") == path_for(coin), "incorrect mnemonic mode or path");
    SecureBytes derived(32);
    const auto address = derive_address(coin, phrase, password, derived);
    require(same_key(saved.data(), derived.data()), "phrase or passphrase does not match the private key");
    return address;
}

Ed25519Public check_pair(const SecureBytes& pair)
{
    Ed25519Seed seed;
    std::copy_n(pair.begin(), seed.size(), seed.begin());
    const auto pub = ed25519_derive_public(seed);
    secure_wipe(seed.data(), seed.size());
    require(std::equal(pub.begin(), pub.end(), pair.begin() + 32), "public key does not match the seed");
    return pub;
}

std::string verify_sol(const Fields& fields, const SecureString& password)
{
    SecureBytes pair(64);
    decode_base58(fields.at("private key"), pair);
    if (fields.contains("mnemonic")) {
        require(fields.at("path") == "m/44'/501'/0'/0'", "incorrect Solana derivation path");
        const Phrase phrase(fields.at("mnemonic"));
        require(phrase.words == 12 || phrase.words == 24, "expected 12 or 24 Solana words");
        std::vector<MnemonicParams, SecureAllocator<MnemonicParams>> params(1);
        std::string error;
        if (!bip39_make_params(phrase.words, password.data(), password.size(), params.front(), error)) {
            throw Error(error);
        }
        const SolKey key(phrase.bits.data(), params.data());
        require(same_key(key.seed.data(), pair.data()), "phrase or passphrase does not match the Solana keypair");
    }
    return verify_solana_pair(pair);
}

std::string verify_ton(const Fields& fields, const SecureString& password)
{
    SecureBytes pair(64);
    decode_hex(fields.at("private key"), pair);
    TonOptions options;
    WipeGuard guard(options.passphrase);
    options.v5 = fields.at("wallet") == "v5r1";
    options.testnet = fields.at("network") == "testnet";
    require(fields.at("wallet") == options.wallet() && fields.at("network") == options.network(), "unknown TON wallet or network");
    const auto tag = fields.at("address").substr(0, 2);
    options.bounceable = tag == "EQ" || tag == "kQ";
    std::string error;
    if (fields.contains("mnemonic")) {
        const auto scheme = fields.at("derivation");
        options.native = scheme == "TON native";
        require(options.native || scheme == "BIP39 m/44'/607'/0'", "invalid TON derivation");
        const Phrase phrase(fields.at("mnemonic"), options.native);
        require(phrase.words == 12 || phrase.words == 24, "expected 12 or 24 TON words");
        options.words = phrase.words;
        options.passphrase = password;
        std::vector<MnemonicParams, SecureAllocator<MnemonicParams>> params(1);
        if (!ton_make_params(options, params.front(), error)) {
            throw Error(error);
        }
        TonKey recovered;
        require(recovered.derive(phrase.bits.data(), params.data()) && same_key(recovered.seed.data(), pair.data()),
                "phrase or password does not match the TON keypair");
    }
    const auto wallet = ton_address(check_pair(pair), options);
    require(wallet.public_key == fields.at("public key"), "incorrect TON public key");
    require(wallet.raw == fields.at("raw address"), "incorrect raw TON address");
    return wallet.friendly;
}

}

std::string verify_solana_pair(const SecureBytes& pair)
{
    return base58::encode(check_pair(pair));
}

std::string verify_record(const std::string& coin, const Fields& fields, const SecureString& password)
{
    const auto address = coin == "sol" ? verify_sol(fields, password)
                       : coin == "ton" ? verify_ton(fields, password)
                                       : verify_secp256k1(coin, fields, password);
    require(address == fields.at("address"), "the saved address does not match the key");
    return address;
}

std::string verify_interactive(Options& options)
{
    SecureString input;
    WipeGuard guard(input);
    const char* prompt = options.input == "key" ? "Private key (hex): " :
                         options.input == "mnemonic" ? "Recovery phrase: " : "Private key (hex) or recovery phrase: ";
    std::string error;
    if (!read_secret_line(prompt, input, error, options.visible)) {
        throw Error("could not read the private key or phrase");
    }
    if (!secure_memory_locked()) {
        term::write_err("warning: input buffers could not be locked in RAM (see SECURITY.md)\n");
    }
    const auto digits = std::count_if(input.begin(), input.end(), [](char c) { return c != ' ' && c != '\t'; });
    const bool looks_like_key = (digits == 64 || digits == 66) &&
                                input.find_first_not_of("0123456789abcdefABCDEFxX \t") == input.npos;
    const bool mnemonic = options.input == "mnemonic" || (options.input.empty() && !looks_like_key);
    SecureBytes key(32);
    if (!mnemonic) {
        require(!options.password_set && !options.prompt && !options.show_key, "this input is a private key");
        std::erase_if(input, [](char c) { return c == ' ' || c == '\t'; });
        decode_key(input, key);
        return verify_key(options.coin, key);
    }
    size_t length = 0;
    for (char c : input) {
        if (c != ' ' && c != '\t') {
            input[length++] = c;
        } else if (length && input[length - 1] != ' ') {
            input[length++] = ' ';
        }
    }
    if (length && input[length - 1] == ' ') {
        --length;
    }
    const Phrase phrase(std::string_view(input.data(), length));
    if (!options.password_set &&
        !read_secret_line("Passphrase (empty for none): ", options.password, error, options.visible && !options.prompt)) {
        throw Error(error);
    }
    const auto address = derive_address(options.coin, phrase, options.password, key);
    std::cout << "path            : " << path_for(options.coin) << "\n";
    if (options.show_key) {
        std::cout.flush();
        term::write_out(options.coin == "eth" ? "private key     : 0x" : "private key     : ");
        term::write_out(to_hex_secret(key.data(), key.size(), true));
        term::write_out("\n");
    }
    return address;
}

}

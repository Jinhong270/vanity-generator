#include "wallet.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <filesystem>
#include <fstream>

#include "../common/term.h"
#include "../onion/onion_host.h"

namespace verification {
namespace {

namespace fs = std::filesystem;

fs::path path_from_utf8(const std::string& value)
{
    return fs::path(std::u8string(value.begin(), value.end()));
}

void read_file(const fs::path& path, SecureString& data, size_t limit)
{
    std::error_code ec;
    require(fs::is_regular_file(path, ec), "cannot open the input file");
    const auto size = fs::file_size(path, ec);
    require(!ec && size && size <= limit, "empty or oversized input file");
    std::ifstream input;
    input.rdbuf()->pubsetbuf(nullptr, 0);
    input.open(path, std::ios::binary);
    data.resize(static_cast<size_t>(size));
    if (size >= 32 && !secure_memory_locked()) {
        term::write_err("warning: input buffers could not be locked in RAM (see SECURITY.md)\n");
    }
    require(input.read(data.data(), static_cast<std::streamsize>(size)) && input.peek() == std::ifstream::traits_type::eof()
            && !input.bad(), "cannot read the input file");
}

std::string_view trim(std::string_view text)
{
    constexpr auto space = " \t\r\n";
    const auto start = text.find_first_not_of(space);
    if (start == text.npos) {
        return {};
    }
    return text.substr(start, text.find_last_not_of(space) - start + 1);
}

class KeypairJson {
public:
    explicit KeypairJson(std::string_view text) : rest_(text) {}

    std::string solana()
    {
        SecureBytes bytes(64);
        take('[');
        for (size_t i = 0; i < bytes.size(); ++i) {
            if (i) {
                take(',');
            }
            const auto parsed = std::from_chars(rest_.data(), rest_.data() + rest_.size(), bytes[i]);
            require(parsed.ec == std::errc{} && (rest_.front() != '0' || parsed.ptr == rest_.data() + 1),
                    "expected a JSON array of 64 bytes");
            rest_.remove_prefix(parsed.ptr - rest_.data());
        }
        take(']');
        require(rest_.empty(), "unexpected data after the Solana keypair");
        return verify_solana_pair(bytes);
    }

    std::string ton()
    {
        static constexpr std::array<std::pair<std::string_view, std::string_view>, 6> names{{
            {"address", "address"}, {"rawAddress", "raw address"}, {"publicKey", "public key"},
            {"secretKey", "private key"}, {"wallet", "wallet"}, {"network", "network"}
        }};
        Fields fields;
        take('{');
        for (size_t i = 0; i < names.size(); ++i) {
            if (i) {
                take(',');
            }
            const auto key = string();
            const auto entry = std::find_if(names.begin(), names.end(), [&](const auto& pair) { return pair.first == key; });
            require(entry != names.end(), "unknown TON JSON field");
            take(':');
            require(fields.emplace(entry->second, string()).second, "duplicate TON JSON field");
        }
        take('}');
        require(rest_.empty(), "unexpected data after the TON wallet");
        return verify_record("ton", fields, {});
    }

private:
    std::string_view rest_;
    SecureString decoded_;

    void take(char c)
    {
        const auto pos = rest_.find_first_not_of(" \t\r\n");
        require(pos != rest_.npos && rest_[pos] == c, "invalid keypair JSON");
        rest_.remove_prefix(pos + 1);
        const auto next = rest_.find_first_not_of(" \t\r\n");
        rest_.remove_prefix(next == rest_.npos ? rest_.size() : next);
    }

    std::string_view string()
    {
        require(rest_.starts_with('"'), "expected a JSON string");
        rest_.remove_prefix(1);
        const auto end = rest_.find('"');
        require(end != rest_.npos, "unterminated keypair string");
        auto result = rest_.substr(0, end);
        rest_.remove_prefix(end + 1);
        if (result.find('\\') == result.npos) {
            return result;
        }
        if (decoded_.empty()) {
            decoded_.reserve(result.size() + rest_.size());
        }
        const auto start = decoded_.size();
        while (!result.empty()) {
            if (!result.starts_with('\\')) {
                decoded_.push_back(result.front());
                result.remove_prefix(1);
                continue;
            }
            require(result.starts_with("\\u00") && result.size() >= 6, "invalid keypair string escape");
            uint8_t byte = 0;
            const auto parsed = std::from_chars(result.data() + 4, result.data() + 6, byte, 16);
            require(parsed.ec == std::errc{} && parsed.ptr == result.data() + 6 && byte >= 32 && byte <= 126,
                    "invalid keypair character");
            decoded_.push_back(static_cast<char>(byte));
            result.remove_prefix(6);
        }
        return std::string_view(decoded_).substr(start);
    }
};

bool match_header(std::string_view line)
{
    if (!line.starts_with("=== match ") || !line.ends_with(" ===") || line.size() < 15) {
        return false;
    }
    const auto index = line.substr(10, line.size() - 14);
    return index.front() != '0' && index.find_first_not_of("0123456789") == index.npos;
}

void check_fields(const std::string& coin, const Fields& fields, bool header)
{
    const bool mnemonic = fields.contains("mnemonic");
    const bool protected_phrase = fields.contains("passphrase");
    require(fields.contains("address") && fields.contains("private key"), "expected an address and a private key");
    size_t required = 2;
    if (coin == "ton") {
        require(header && fields.contains("raw address") && fields.contains("wallet") &&
                fields.contains("network") && fields.contains("public key"), "incomplete TON wallet record");
        required += 4;
    } else if (coin != "sol") {
        require(fields.contains("mode"), "missing key mode");
        ++required;
    }
    if (mnemonic) {
        require(fields.contains(coin == "ton" ? "derivation" : "path") && (coin != "sol" || header),
                "missing recovery phrase metadata");
        required += 2;
    }
    if (protected_phrase) {
        require(mnemonic && fields.at("passphrase") == "required, not stored in this file", "invalid passphrase marker");
        ++required;
    }
    require(fields.size() == required, "unexpected wallet field");
}

std::vector<std::string> verify_text(const Options& options, std::string_view text)
{
    const bool secp = options.coin == "eth" || options.coin == "tron";
    bool used_password = false;
    bool header = false;
    Fields fields;
    std::vector<std::string> addresses;
    const SecureString empty;
    const auto finish = [&] {
        check_fields(options.coin, fields, header);
        const bool protected_phrase = fields.contains("passphrase");
        require(!protected_phrase || !options.password.empty(), "this phrase requires a password, use --ask-passphrase");
        used_password |= protected_phrase;
        addresses.push_back(verify_record(options.coin, fields, protected_phrase ? options.password : empty));
        fields.clear();
        header = false;
    };
    while (!text.empty()) {
        const auto end = text.find_first_of("\r\n");
        const auto line = trim(text.substr(0, end));
        text.remove_prefix(end == text.npos ? text.size() : end + 1);
        if (line.empty()) {
            continue;
        }
        if (match_header(line)) {
            if (!fields.empty() || header) {
                finish();
            }
            header = true;
            continue;
        }
        const auto sep = line.find(':');
        require(sep != line.npos, "invalid wallet record");
        const auto name = trim(line.substr(0, sep));
        const auto value = trim(line.substr(sep + 1));
        if (name == "address" && fields.contains("address") && (secp || options.coin == "sol")) {
            finish();
        }
        require(!name.empty() && !value.empty() && fields.size() < 9 && fields.emplace(name, value).second,
                "invalid or duplicate wallet field");
    }
    finish();
    require(options.password.empty() || used_password, "no phrase in this file is marked as requiring a password");
    return addresses;
}

}

std::vector<std::string> verify_file(const Options& options)
{
    SecureString data;
    WipeGuard guard(data);
    read_file(path_from_utf8(options.input), data, 64 * 1024 * 1024);
    std::string_view text(data);
    if (text.starts_with("\xEF\xBB\xBF")) {
        text.remove_prefix(3);
    }
    text = trim(text);
    require(!text.empty(), "empty wallet file");
    if (text.front() == '[' || text.front() == '{') {
        require(options.password.empty(), "JSON keypairs have no recovery phrase to check");
        KeypairJson json(text);
        if (options.coin == "sol") {
            return {json.solana()};
        }
        require(options.coin == "ton", "expected a text export");
        return {json.ton()};
    }
    return verify_text(options, text);
}

std::string verify_onion(const std::string& directory)
{
    const auto folder = path_from_utf8(directory);
    SecureString secret, public_file, hostname;
    WipeGuard secret_guard(secret);
    WipeGuard public_guard(public_file);
    WipeGuard hostname_guard(hostname);
    read_file(folder / "hs_ed25519_secret_key", secret, 96);
    read_file(folder / "hs_ed25519_public_key", public_file, 64);
    read_file(folder / "hostname", hostname, 256);
    Ed25519Public derived;
    std::string error;
    if (!onion_check_key_files(secret, public_file, derived, error)) {
        throw Error(error);
    }
    const auto address = onion_address_text(derived) + ".onion";
    require(trim(hostname) == address, "the hostname does not match the public key");
    return address;
}

}

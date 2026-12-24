#include "eth_cli.h"

#include <cctype>
#include <ostream>

#include "../common/ui_options.h"

namespace {

bool parse_number(const std::string& s, uint64_t& out)
{
    if (s.empty() || s.size() > 12) {
        return false;
    }
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    out = v;
    return true;
}

bool strip_hex_prefix(std::string& text, const char* name, std::string& error)
{
    if (text.starts_with("0x") || text.starts_with("0X")) {
        text.erase(0, 2);
        if (text.empty()) {
            error = std::string(name) + " needs hexadecimal digits after 0x, for example 0xAbC";
            return false;
        }
    }
    return true;
}

bool check_hex(const std::string& s, const char* name, std::string& error)
{
    for (char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            error = std::string("--") + name + " accepts only hexadecimal digits (0-9, a-f, A-F)";
            if (s.starts_with("0x") || s.starts_with("0X")) {
                error += ". Use 0x only once at the start of a pattern or --prefix";
            }
            return false;
        }
    }
    return true;
}

bool compose_pattern(EthOptions& options, std::string& error)
{
    if (!strip_hex_prefix(options.pattern, "the pattern", error) || !strip_hex_prefix(options.prefix, "--prefix", error)) {
        return false;
    }
    const bool parts = !options.prefix.empty() || !options.suffix.empty() || !options.middle.empty();
    if (!parts) {
        if (options.middle_at >= 0) {
            error = "--middle-at requires --middle";
            return false;
        }
        if (options.pattern.empty()) {
            error = "an Ethereum pattern is required, for example 0xAbC or --suffix 8888";
            return false;
        }
        if (options.pattern.find('*') == std::string::npos) {
            options.pattern += '*';
        }
        return true;
    }
    if (!options.pattern.empty()) {
        error = "use either --pattern or --prefix/--middle/--suffix, not both";
        return false;
    }
    if (!check_hex(options.prefix, "prefix", error) || !check_hex(options.middle, "middle", error) ||
        !check_hex(options.suffix, "suffix", error)) {
        return false;
    }
    const long p = static_cast<long>(options.prefix.size());
    const long m = static_cast<long>(options.middle.size());
    const long s = static_cast<long>(options.suffix.size());
    if (p + m + s > 40) {
        error = "prefix, middle and suffix together are longer than the 40 digits of an address";
        return false;
    }
    long at = p;
    if (m > 0) {
        const long low = p;
        const long high = 40 - s - m;
        if (options.middle_at >= 0) {
            at = options.middle_at;
            if (at < low || at > high) {
                error = "--middle-at must be between " + std::to_string(low) + " and " + std::to_string(high) +
                        " for this prefix, middle and suffix";
                return false;
            }
        } else {
            at = (40 - m) / 2;
            if (at < low) {
                at = low;
            }
            if (at > high) {
                at = high;
            }
        }
    } else if (options.middle_at >= 0) {
        error = "--middle-at requires --middle";
        return false;
    }
    options.pattern = options.prefix + std::string(static_cast<size_t>(at - p), '*') + options.middle +
                      std::string(static_cast<size_t>(40 - s - (at + m)), '*') + options.suffix;
    return true;
}

}

bool parse_eth_options(std::vector<std::string>& args, EthOptions& options, std::string& error)
{
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& arg = args[i];
        auto take = [&](std::string& target) -> bool {
            if (!has_option_value(args, i)) {
                error = "missing value for " + arg;
                return false;
            }
            target = args[++i];
            return true;
        };
        std::string text;
        uint64_t number = 0;
        if (arg == "--help" || arg == "-h") {
            options.help = true;
        } else if (arg == "--pattern") {
            if (!take(options.pattern)) {
                return false;
            }
        } else if (arg == "--prefix") {
            if (!take(options.prefix)) {
                return false;
            }
        } else if (arg == "--suffix") {
            if (!take(options.suffix)) {
                return false;
            }
        } else if (arg == "--middle") {
            if (!take(options.middle)) {
                return false;
            }
        } else if (arg == "--middle-at") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number > 39) {
                error = "invalid value for --middle-at: " + text + " (expected 0 to 39)";
                return false;
            }
            options.middle_at = static_cast<int>(number);
        } else if (arg == "--mode") {
            if (!take(text)) {
                return false;
            }
            if (text == "key") {
                options.mode = EthMode::Key;
            } else if (text == "mnemonic") {
                options.mode = EthMode::Mnemonic;
            } else {
                error = "invalid value for --mode: " + text + " (expected key or mnemonic)";
                return false;
            }
        } else if (arg == "--words") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || (number != 12 && number != 24)) {
                error = "invalid value for --words: " + text + " (expected 12 or 24)";
                return false;
            }
            options.words = static_cast<uint32_t>(number);
            options.words_set = true;
        } else if (arg == "--passphrase") {
            if (options.passphrase_set) {
                error = "--passphrase was specified more than once";
                return false;
            }
            if (!has_option_value(args, i, true)) {
                error = "missing value for " + arg;
                return false;
            }
            std::string& value = args[++i];
            options.passphrase.reserve(256);
            options.passphrase.assign(value.data(), value.size());
            secure_clear(value);
            options.passphrase_set = true;
        } else if (arg == "--ask-passphrase") {
            options.ask_passphrase = true;
        } else if (arg == "--output") {
            if (!options.output.empty()) {
                error = "--output was specified more than once";
                return false;
            }
            if (!take(options.output)) {
                return false;
            }
        } else if (arg == "--hide-secret") {
            options.hide_secret = true;
        } else if (arg == "--case-sensitive") {
            options.case_sensitive = true;
        } else if (arg == "--no-gpu-sweep") {
            options.gpu.no_gpu_sweep = true;
        } else if (arg == "--count") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number == 0 || number > 1000000) {
                error = "invalid value for --count: " + text;
                return false;
            }
            options.count = static_cast<uint32_t>(number);
        } else if (arg == "--opencl") {
            options.gpu.opencl = true;
        } else if (arg == "--force") {
            options.gpu.force = true;
        } else if (arg == "--device") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number > 1024) {
                error = "invalid value for --device: " + text;
                return false;
            }
            options.gpu.device = static_cast<int>(number);
        } else if (arg == "--threads") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number == 0 || number > 256) {
                error = "invalid value for --threads: " + text;
                return false;
            }
            options.threads = static_cast<unsigned>(number);
        } else if (!arg.empty() && arg[0] != '-' && options.pattern.empty()) {
            options.pattern = arg;
        } else {
            error = "unknown argument: " + arg;
            return false;
        }
    }
    if (options.help) {
        return true;
    }
    if (!options.gpu.validate(error)) {
        return false;
    }
    if (options.mode == EthMode::Key) {
        if (options.words_set) {
            error = "--words only applies to --mode mnemonic";
            return false;
        }
        if (options.passphrase_set || options.ask_passphrase) {
            error = "a passphrase only applies to --mode mnemonic";
            return false;
        }
        if (options.gpu.no_gpu_sweep) {
            error = "--no-gpu-sweep only applies to --mode mnemonic";
            return false;
        }
    }
    if (options.passphrase_set && options.ask_passphrase) {
        error = "use either --passphrase or --ask-passphrase, not both";
        return false;
    }
    if (!compose_pattern(options, error)) {
        return false;
    }
    if (options.hide_secret && options.output.empty()) {
        error = "--hide-secret requires --output";
        return false;
    }
    return validate_output_paths(options.output, {}, error);
}

void print_eth_usage(std::ostream& out)
{
    out << "Usage: vanity-generator eth [pattern] [options]\n"
           "Alias: vanity-generator ethereum [pattern] [options]\n"
           "\n"
           "Searches for an Ethereum address whose 40 hexadecimal digits match a pattern. The\n"
           "leading 0x is fixed. Two modes are available:\n"
           "  key        every candidate is an independent random private key (very fast)\n"
           "  mnemonic   every candidate is a random BIP39 recovery phrase of 12 or 24 words,\n"
           "             optionally protected by a passphrase, derived at m/44'/60'/0'/0/0\n"
           "             (the first account of MetaMask and most other wallets; much slower)\n"
           "\n"
           "Pattern: optionally start with 0x or 0X. A short string of hexadecimal digits is a\n"
           "prefix. A single run of '*' fills the remaining positions. With multiple runs, use\n"
           "exactly 40 characters after 0x and each '*' matches one digit. Case is ignored unless\n"
           "--case-sensitive is set, which matches the EIP-55 checksum casing that wallets display.\n"
           "  0xAbC            same prefix as AbC, 0xAbC* or --prefix 0xAbC\n"
           "  8888*            address starts with 0x8888\n"
           "  *6666            address ends with 0x...6666\n"
           "  8888*6666        fixed start and fixed end\n"
           "\n"
           "Instead of a pattern the three parts can be given separately:\n"
           "  --prefix <hex>     leading digits, optionally preceded by 0x or 0X\n"
           "  --middle <hex>     digits somewhere in the middle (centered unless --middle-at is given)\n"
           "  --middle-at <n>    position of the first middle digit, 0 to 39 (0 is the digit after 0x)\n"
           "  --suffix <hex>     trailing digits\n"
           "\n"
           "Options:\n"
           "  --pattern <text>   address pattern (may also be given as the first argument)\n"
           "  --mode <mode>      key or mnemonic, default key\n"
           "  --words <n>        12 or 24 words, default 12 (mnemonic mode)\n"
           "  --passphrase <t>   BIP39 passphrase, printable ASCII only (mnemonic mode); it can end up\n"
           "                     in your shell history, so --ask-passphrase is safer\n"
           "  --ask-passphrase   type the passphrase without echo (mnemonic mode)\n"
           "  --case-sensitive   also match the upper and lower case of the pattern letters against the\n"
           "                     EIP-55 checksum casing; every letter doubles the expected work\n"
           "  --count <n>        number of matching addresses to find, default 1\n"
           "  --threads <n>      CPU threads for generating start keys (key mode), default all\n"
           "  --output <file>    append the results, including the secrets, to this file\n"
           "  --hide-secret      do not print secrets to the console (needs --output)\n"
           "  --no-gpu-sweep     CUDA mnemonic mode: skip the final overwrite of free video memory\n"
           "  --help             show this text\n"
           "\n"
           "Examples:\n"
           "  vanity-generator ethereum 0xAbC --case-sensitive\n"
           "  vanity-generator eth --prefix 8888 --suffix 6666 --output vanity.secret --hide-secret\n"
           "  vanity-generator eth --prefix 888 --middle DEAD --middle-at 18 --suffix 666\n"
           "  vanity-generator eth --case-sensitive --prefix AbC --suffix dEf\n"
           "  vanity-generator eth --mode mnemonic --words 24 --ask-passphrase \"*CAFE\" --output vanity.secret\n";
    print_gpu_usage(out);
}

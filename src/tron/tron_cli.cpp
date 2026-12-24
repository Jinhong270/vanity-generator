#include "tron_cli.h"

#include <ostream>

#include "../common/ui_options.h"
#include "tron_host.h"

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

bool compose_pattern(TronOptions& options, std::string& error)
{
    const bool parts = !options.prefix.empty() || !options.suffix.empty() || !options.middle.empty();
    if (!parts) {
        if (options.middle_at >= 0) {
            error = "--middle-at requires --middle";
            return false;
        }
        if (options.pattern.empty()) {
            error = "a TRON pattern is required. Try --prefix TAbc, --suffix 8888 or \"TX*66\"";
            return false;
        }
        return true;
    }
    if (!options.pattern.empty()) {
        error = "choose one TRON pattern such as \"TX*66\" or separate parts such as --prefix TX --suffix 66";
        return false;
    }
    if (!validate_tron_part(options.prefix, "--prefix", options.ignore_case, error) ||
        !validate_tron_part(options.middle, "--middle", options.ignore_case, error) ||
        !validate_tron_part(options.suffix, "--suffix", options.ignore_case, error)) {
        return false;
    }
    const long p = static_cast<long>(options.prefix.size());
    const long m = static_cast<long>(options.middle.size());
    const long s = static_cast<long>(options.suffix.size());
    if (p + m + s > kTronLength) {
        error = "TRON prefix, middle and suffix total " + std::to_string(p + m + s) +
                " characters. The limit is 34 including the leading T";
        return false;
    }
    long at = p;
    if (m > 0) {
        const long low = p;
        const long high = kTronLength - s - m;
        if (options.middle_at >= 0) {
            at = options.middle_at;
            if (at < low || at > high) {
                error = "--middle-at " + std::to_string(at) + " would overlap another part or exceed the address. Use " +
                        std::to_string(low) + " to " + std::to_string(high) + " (position 0 is the leading T)";
                return false;
            }
        } else {
            at = (kTronLength - m) / 2;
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
                      std::string(static_cast<size_t>(kTronLength - s - (at + m)), '*') + options.suffix;
    return true;
}

}

bool parse_tron_options(std::vector<std::string>& args, TronOptions& options, std::string& error)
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
            if (!parse_number(text, number) || number >= static_cast<uint64_t>(kTronLength)) {
                error = "invalid value for --middle-at: " + text + " (expected 0 to 33, position 0 is the leading T)";
                return false;
            }
            options.middle_at = static_cast<int>(number);
        } else if (arg == "--mode") {
            if (!take(text)) {
                return false;
            }
            if (text == "key") {
                options.mode = TronMode::Key;
            } else if (text == "mnemonic") {
                options.mode = TronMode::Mnemonic;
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
        } else if (arg == "--ignore-case") {
            options.ignore_case = true;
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
    if (options.mode == TronMode::Key) {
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

void print_tron_usage(std::ostream& out)
{
    out << "Usage: vanity-generator tron [pattern] [options]\n"
           "\n"
           "Searches for a TRON (TRX) address that matches a pattern. An address is 34 Base58\n"
           "characters and always starts with T. Two modes are available:\n"
           "  key        every candidate is an independent random private key (very fast)\n"
           "  mnemonic   every candidate is a random BIP39 recovery phrase of 12 or 24 words,\n"
           "             optionally protected by a passphrase, derived at m/44'/195'/0'/0/0\n"
           "             (the first account of TronLink and most other wallets; much slower)\n"
           "\n"
           "Pattern: Base58 characters and '*'. A single run of '*' is stretched to fill the 34\n"
           "characters; otherwise the pattern must be exactly 34 characters and each '*' then\n"
           "stands for one character. The case of letters matters unless --ignore-case is given.\n"
           "Base58 has no 0, O, I or l, and the character after the leading T is always one of\n"
           "9ABCDEFGHJKLMNPQRSTUVWXYZ. Longer prefixes beginning with T9 or TZ have extra limits.\n"
           "Choose at least one character after T. Use '*' only in a pattern, never in a part.\n"
           "  TAbc*            address starts with TAbc\n"
           "  *8888            address ends with 8888\n"
           "  TX*6666          fixed start and fixed end\n"
           "\n"
           "Instead of a pattern the three parts can be given separately:\n"
           "  --prefix <text>    leading characters, starting with T\n"
           "  --middle <text>    characters somewhere in the middle (centered unless --middle-at is given)\n"
           "  --middle-at <n>    position of the first middle character, 0 to 33 (0 is the leading T)\n"
           "  --suffix <text>    trailing characters\n"
           "\n"
           "Options:\n"
           "  --pattern <text>   address pattern (may also be given as the first argument)\n"
           "  --mode <mode>      key or mnemonic, default key\n"
           "  --words <n>        12 or 24 words, default 12 (mnemonic mode)\n"
           "  --passphrase <t>   BIP39 passphrase, printable ASCII only (mnemonic mode); it can end up\n"
           "                     in your shell history, so --ask-passphrase is safer\n"
           "  --ask-passphrase   type the passphrase without echo (mnemonic mode)\n"
           "  --ignore-case      accept upper and lower case for every letter of the pattern\n"
           "  --count <n>        number of matching addresses to find, default 1\n"
           "  --threads <n>      CPU threads for generating start keys (key mode), default all\n"
           "  --output <file>    append the results, including the secrets, to this file\n"
           "  --hide-secret      do not print secrets to the console (needs --output)\n"
           "  --no-gpu-sweep     CUDA mnemonic mode: skip the final overwrite of free video memory\n"
           "  --help             show this text\n"
           "\n"
           "Examples:\n"
           "  vanity-generator tron --suffix 8888 --output vanity.secret --hide-secret\n"
           "  vanity-generator tron --prefix TRX --suffix 66 --output vanity.secret --hide-secret\n"
           "  vanity-generator tron --ignore-case --suffix babe\n"
           "  vanity-generator tron --mode mnemonic --words 12 \"*88\" --output vanity.secret\n";
    print_gpu_usage(out);
}

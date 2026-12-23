#include "sol_cli.h"

#include <charconv>
#include <ostream>

bool parse_sol_options(std::vector<std::string>& args, SolOptions& options, std::string& error)
{
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& arg = args[i];
        auto take = [&](std::string& target) -> bool {
            if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].starts_with("--") || args[i + 1] == "-h") {
                error = "missing value for " + arg;
                return false;
            }
            if (!target.empty()) {
                error = arg + " was specified more than once";
                return false;
            }
            target = args[++i];
            return true;
        };
        std::string text;
        uint32_t number = 0;
        auto take_number = [&](uint32_t low, uint32_t high) -> bool {
            if (!take(text)) {
                return false;
            }
            const auto end = text.data() + text.size();
            const auto result = std::from_chars(text.data(), end, number);
            if (result.ec != std::errc{} || result.ptr != end || number < low || number > high) {
                error = "invalid value for " + arg + ": " + text + " (expected " + std::to_string(low) + " to " +
                        std::to_string(high) + ")";
                return false;
            }
            return true;
        };
        if (arg == "--help" || arg == "-h") {
            options.help = true;
        } else if (arg == "--mode") {
            if (!take(text)) {
                return false;
            }
            if (text == "key") {
                options.mode = SolMode::Key;
            } else if (text == "mnemonic") {
                options.mode = SolMode::Mnemonic;
            } else {
                error = "invalid value for --mode: " + text + " (expected key or mnemonic)";
                return false;
            }
        } else if (arg == "--words") {
            if (!take(text)) {
                return false;
            }
            if (text != "12" && text != "24") {
                error = "invalid value for --words: " + text + " (expected 12 or 24)";
                return false;
            }
            options.words = text == "12" ? 12u : 24u;
            options.words_set = true;
        } else if (arg == "--passphrase") {
            if (i + 1 >= args.size() || args[i + 1].starts_with("--") || args[i + 1] == "-h") {
                error = "missing value for --passphrase";
                return false;
            }
            if (options.passphrase_set) {
                error = "--passphrase was specified more than once";
                return false;
            }
            std::string& value = args[++i];
            options.passphrase.assign(value.data(), value.size());
            secure_clear(value);
            options.passphrase_set = true;
        } else if (arg == "--ask-passphrase") {
            options.ask_passphrase = true;
        } else if (arg == "--pattern") {
            if (!take(options.pattern)) {
                return false;
            }
        } else if (arg == "--prefix") {
            if (!take(options.prefix)) {
                return false;
            }
        } else if (arg == "--middle") {
            if (!take(options.middle)) {
                return false;
            }
        } else if (arg == "--middle-at") {
            if (!take_number(0, 43)) {
                return false;
            }
            options.middle_at = static_cast<int>(number);
        } else if (arg == "--suffix") {
            if (!take(options.suffix)) {
                return false;
            }
        } else if (arg == "--ignore-case") {
            options.ignore_case = true;
        } else if (arg == "--count") {
            if (!take_number(1, 1000000)) {
                return false;
            }
            options.count = number;
        } else if (arg == "--output") {
            if (!take(options.output)) {
                return false;
            }
        } else if (arg == "--keypair") {
            if (!take(options.keypair)) {
                return false;
            }
        } else if (arg == "--hide-secret") {
            options.hide_secret = true;
        } else if (arg == "--no-gpu-sweep") {
            options.gpu.no_gpu_sweep = true;
        } else if (arg == "--opencl") {
            options.gpu.opencl = true;
        } else if (arg == "--force") {
            options.gpu.force = true;
        } else if (arg == "--device") {
            if (!take_number(0, 1024)) {
                return false;
            }
            options.gpu.device = static_cast<int>(number);
        } else if (!arg.empty() && arg[0] != '-' && options.pattern.empty()) {
            options.pattern = arg;
        } else {
            error = arg.empty() ? "empty Solana pattern" : "unknown argument: " + arg;
            return false;
        }
    }
    if (options.help) {
        return true;
    }
    if (!options.gpu.validate(error)) {
        return false;
    }
    if (options.mode == SolMode::Key) {
        if (options.words_set) {
            error = "--words only applies to --mode mnemonic";
            return false;
        }
        if (options.passphrase_set || options.ask_passphrase) {
            error = "a passphrase only applies to --mode mnemonic";
            return false;
        }
    }
    if (options.passphrase_set && options.ask_passphrase) {
        error = "use either --passphrase or --ask-passphrase";
        return false;
    }
    if (!options.pattern.empty() && (!options.prefix.empty() || !options.middle.empty() || !options.suffix.empty())) {
        error = "use either a Solana pattern or --prefix/--middle/--suffix";
        return false;
    }
    if (options.middle_at >= 0 && options.middle.empty()) {
        error = "--middle-at requires --middle";
        return false;
    }
    if (!options.keypair.empty() && !options.output.empty()) {
        if (options.mode == SolMode::Key) {
            error = "use either --keypair or --output in key mode";
            return false;
        }
        if (options.keypair == options.output) {
            error = "--keypair and --output require different files";
            return false;
        }
    }
    if (!options.keypair.empty() && options.count != 1) {
        error = "--keypair requires --count 1";
        return false;
    }
    if (options.hide_secret && options.output.empty()) {
        if (options.mode == SolMode::Mnemonic) {
            error = "--hide-secret requires --output in mnemonic mode because --keypair omits the recovery phrase";
            return false;
        }
        if (options.keypair.empty()) {
            error = "--hide-secret requires --output or --keypair";
            return false;
        }
    }
    return true;
}

void print_sol_usage(std::ostream& out)
{
    out << "Usage: vanity-generator sol [pattern] [options]\n"
           "Alias: vanity-generator solana [pattern] [options]\n"
           "\n"
           "Generates Solana Ed25519 keypairs. Omit the pattern for a random address.\n"
           "Addresses have 32 to 44 Base58 characters (no 0, O, I or l). Case matters by default.\n"
           "Plain text matches a prefix. A single run of '*' matches any number of characters.\n"
           "With multiple runs, the pattern must span the entire address, one character per '*'.\n"
           "\n"
           "Choose a pattern or specify literal parts separately:\n"
           "  --pattern <text>   address pattern, also accepted as a positional argument\n"
           "  --prefix <text>    leading characters\n"
           "  --middle <text>    middle characters, centered by default\n"
           "  --middle-at <n>    start of the middle part, 0 to 43 (first character is 0)\n"
           "  --suffix <text>    trailing characters\n"
           "\n"
           "Options:\n"
           "  --mode <mode>      key (default) for random Ed25519 keypairs, or mnemonic for an\n"
           "                     English BIP39 recovery phrase with fixed path m/44'/501'/0'/0'\n"
           "  --words <n>        12 or 24 English words, default 12 (mnemonic mode)\n"
           "  --ask-passphrase   prompt for a BIP39 passphrase without echo (mnemonic mode)\n"
           "  --passphrase <t>   BIP39 passphrase, printable ASCII only (mnemonic mode)\n"
           "                     Use --ask-passphrase to keep it out of shell history.\n"
           "  --ignore-case      accept either case when matching letters\n"
           "  --count <n>        number of matching addresses to generate, default 1\n"
           "  --output <file>    append addresses, Base58 private keys and any recovery phrases\n"
           "                     to a text file. The passphrase is never saved.\n"
           "  --keypair <file>   create a new Solana CLI JSON file for one keypair (--count 1)\n"
           "                     The JSON omits the phrase. Only mnemonic mode allows both files.\n"
           "  --hide-secret      omit secrets from the console. Requires --output in mnemonic\n"
           "                     mode and either --output or --keypair in key mode.\n"
           "  --no-gpu-sweep     CUDA only: skip the final overwrite of free video memory\n"
           "  --help             show this text\n"
           "\n"
           "Examples:\n"
           "  vanity-generator sol --keypair wallet.keypair.json --hide-secret\n"
           "  vanity-generator solana \"A*88\" --keypair vanity.keypair.json --hide-secret\n"
           "  vanity-generator sol --prefix Ab --suffix 7 --count 2 --output vanity.secret --hide-secret\n"
           "  vanity-generator sol --mode mnemonic --words 24 --ask-passphrase --output wallet.secret --hide-secret\n"
           "  vanity-generator sol --mode mnemonic --output keys.secret --keypair keys.keypair.json --hide-secret\n";
    print_gpu_usage(out);
}

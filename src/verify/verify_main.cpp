#include "verify.h"

#include <iostream>

#include "wallet.h"
#include "../common/bip39.h"
#include "../common/command.h"
#include "../common/console.h"
#include "../common/ui_options.h"

namespace {

using verification::Options;
using verification::require;

void parse_options(std::vector<std::string>& args, Options& options)
{
    require(args.size() >= 2, "choose eth, tron, sol, ton or onion after verify");
    options.coin = canonical_command(args[1]);
    require(is_generator(options.coin) && options.coin != "gpg", "verify supports eth, tron, sol, ton and onion");
    for (size_t i = 2; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg == "--expect") {
            require(options.expected.empty() && has_option_value(args, i), "specify --expect once with an address");
            options.expected = args[++i];
        } else if (arg == "--visible") {
            options.visible = true;
        } else if (arg == "--show-key") {
            options.show_key = true;
        } else if (arg == "--ask-passphrase" || arg == "--passphrase") {
            require(!options.password_set && !options.prompt, "choose one passphrase option only once");
            if (arg == "--ask-passphrase") {
                options.prompt = true;
            } else {
                require(has_option_value(args, i, true), "missing value for --passphrase");
                auto& input = args[++i];
                options.password.assign(input.data(), input.size());
                secure_clear(input);
                options.password_set = true;
            }
        } else {
            require(options.input.empty() && !arg.empty() && arg.front() != '-', "unexpected verify argument");
            options.input = arg;
        }
    }
    require(options.interactive() || !options.input.empty(), "a keypair file or onion service folder is required");
    require(options.interactive() || (!options.visible && !options.show_key),
            "--visible and --show-key only apply to interactive eth and tron verification");
    require(!options.show_key || options.input != "key", "--show-key is for mnemonic verification");
    if (options.coin == "onion" || (options.interactive() && options.input == "key")) {
        require(!options.prompt && !options.password_set, "this input does not use a passphrase");
    }
}

std::string comparison_text(const std::string& coin, std::string address)
{
    if (coin == "eth" || coin == "onion") {
        address = ascii_lower(address);
        if (coin == "onion" && !address.ends_with(".onion")) {
            address += ".onion";
        }
    }
    return address;
}

}

void print_verify_usage(std::ostream& out)
{
    out << "Usage: vanity-generator verify <coin> [input] [options]\n"
           "\n"
           "  verify eth   [key|mnemonic|file]    Ethereum (alias: ethereum)\n"
           "  verify tron  [key|mnemonic|file]    TRON\n"
           "  verify sol   <file>                 Solana text or JSON (alias: solana)\n"
           "  verify ton   <file>                 TON wallet text or JSON\n"
           "  verify onion <folder>               Tor v3 service key folder (alias: tor)\n"
           "\n"
           "Checks run locally on the CPU. For eth and tron, omit the input to detect\n"
           "a private key or recovery phrase at the prompt. Never put these on the command line.\n"
           "\n"
           "  --expect <address>  compare one result with the expected address\n"
           "  --ask-passphrase    read a password for a protected recovery phrase without echo\n"
           "  --passphrase <text> pass a password directly (may remain in shell history)\n"
           "  --visible           echo interactive eth or tron input on the terminal\n"
           "  --show-key          print the private key derived from an interactive phrase\n"
           "\n"
           "Exit codes: 0 valid, 1 invalid input or mismatch, 2 usage error.\n";
}

int verify_main(std::vector<std::string>& args)
{
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--passphrase") {
            ++i;
        } else if (args[i] == "--help" || args[i] == "-h") {
            print_verify_usage(std::cout);
            return 0;
        }
    }
    Options options;
    WipeGuard guard(options.password);
    try {
        parse_options(args, options);
    } catch (const verification::Error& e) {
        std::cerr << "error: " << e.what() << "\nRun \"vanity-generator verify --help\" for usage.\n";
        return 2;
    }

    try {
        std::string error;
        if (options.password_set) {
            std::cerr << "warning: a command-line passphrase may remain in shell history. Use --ask-passphrase instead.\n";
        }
        if (options.coin != "onion" && !bip39_words_ok(error)) {
            throw verification::Error(error);
        }
        std::vector<std::string> addresses;
        if (options.interactive()) {
            addresses.push_back(verification::verify_interactive(options));
        } else if (options.coin == "onion") {
            addresses.push_back(verification::verify_onion(options.input));
            std::cout << "secret key      : valid and matches the public key\n";
        } else {
            if (options.prompt && !read_secret_line("Passphrase: ", options.password, error)) {
                throw verification::Error(error);
            }
            if (!validate_passphrase(options.password.data(), options.password.size(), error)) {
                throw verification::Error(error);
            }
            addresses = verification::verify_file(options);
        }
        require(options.expected.empty() || addresses.size() == 1, "--expect requires exactly one result");
        for (const auto& address : addresses) {
            std::cout << "address         : " << address << "\n";
        }
        if (!options.expected.empty()) {
            const bool matched = comparison_text(options.coin, addresses.front()) == comparison_text(options.coin, options.expected);
            std::cout << "result          : " << (matched ? "MATCH" : "MISMATCH") << "\n";
            return matched ? 0 : 1;
        }
        if (options.interactive()) {
            std::cout << "result          : address derived (use --expect to compare)\n";
        } else {
            std::cout << "result          : VALID\n";
        }
        return 0;
    } catch (const verification::Error& e) {
        std::cerr << "error: " << e.what() << "\n";
    } catch (const std::exception&) {
        std::cerr << "error: verification could not be completed\n";
    }
    return 1;
}

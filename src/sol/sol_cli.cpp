#include "sol_cli.h"

#include <ostream>

bool parse_sol_options(std::vector<std::string>& args, SolOptions& options, std::string& error)
{
    for (size_t i = 1; i < args.size(); ++i) {
        if (!options.parse_option(args, i, 43, error)) {
            return false;
        }
    }
    return options.validate(error);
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
           "  --threads <n>      CPU workers for verifying matches, 1 to 256, default 1\n"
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

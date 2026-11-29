#include <iostream>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#endif

#include "gpg/gpg_cli.h"
#include "eth/eth_cli.h"
#include "eth/eth_main.h"
#include "gpg/gpg_main.h"

namespace {

std::vector<std::string> collect_arguments(int argc, char** argv)
{
    std::vector<std::string> args;
#if defined(_WIN32)
    int wide_count = 0;
    LPWSTR* wide = CommandLineToArgvW(GetCommandLineW(), &wide_count);
    if (wide != nullptr) {
        for (int i = 0; i < wide_count; ++i) {
            const int size = WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, nullptr, 0, nullptr, nullptr);
            std::string utf8(size > 1 ? static_cast<size_t>(size - 1) : 0u, '\0');
            if (size > 1) {
                WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, &utf8[0], size, nullptr, nullptr);
            }
            args.push_back(std::move(utf8));
        }
        LocalFree(wide);
        return args;
    }
#endif
    for (int i = 0; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }
    return args;
}

void print_main_usage(std::ostream& out)
{
    out << "vanity-generator - GPU accelerated vanity key generator\n"
           "\n"
           "Usage: vanity-generator <command> [options]\n"
           "\n"
           "Commands:\n"
           "  gpg    OpenPGP (GnuPG) Ed25519 key with a vanity fingerprint\n"
           "  eth    Ethereum address with a vanity prefix, middle and/or suffix\n"
           "  help   show the help of a command, for example: vanity-generator help eth\n"
           "\n"
           "Run \"vanity-generator <command> --help\" for the options of a command.\n";
}

}

int main(int argc, char** argv)
{
#if defined(_WIN32)
    SetConsoleOutputCP(CP_UTF8);
#endif
    const std::vector<std::string> args = collect_arguments(argc, argv);
    if (args.size() < 2) {
        print_main_usage(std::cerr);
        return 2;
    }
    const std::string& command = args[1];
    if (command == "help" || command == "--help" || command == "-h") {
        if (args.size() >= 3 && args[2] == "gpg") {
            print_gpg_usage(std::cout);
        } else if (args.size() >= 3 && args[2] == "eth") {
            print_eth_usage(std::cout);
        } else if (args.size() >= 3) {
            std::cerr << "error: unknown command: " << args[2] << "\n\n";
            print_main_usage(std::cerr);
            return 2;
        } else {
            print_main_usage(std::cout);
        }
        return 0;
    }
    std::vector<std::string> sub;
    sub.push_back(args[0] + " " + command);
    sub.insert(sub.end(), args.begin() + 2, args.end());
    if (command == "gpg") {
        return gpg_main(sub);
    }
    if (command == "eth") {
        return eth_main(sub);
    }
    std::cerr << "error: unknown command: " << command << "\n\n";
    print_main_usage(std::cerr);
    return 2;
}

#include <cstring>
#include <cwchar>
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

#include "benchmark/benchmark.h"
#include "common/command.h"
#include "common/gpu_backend.h"
#include "common/gpu_options.h"
#include "common/secure.h"
#include "common/ui_options.h"
#include "common/version.h"
#include "gpg/gpg_cli.h"
#include "eth/eth_cli.h"
#include "eth/eth_main.h"
#include "gpg/gpg_main.h"
#include "monitor/monitor_main.h"
#include "onion/onion_cli.h"
#include "onion/onion_main.h"
#include "sol/sol_cli.h"
#include "sol/sol_main.h"
#include "ton/ton_cli.h"
#include "ton/ton_main.h"
#include "tron/tron_cli.h"
#include "tron/tron_main.h"
#include "verify/verify.h"

namespace {

std::vector<std::string> collect_arguments(int argc, char** argv)
{
    std::vector<std::string> args;
#if defined(_WIN32)
    int wide_count = 0;
    LPWSTR* wide = CommandLineToArgvW(GetCommandLineW(), &wide_count);
    if (wide != nullptr) {
        args.reserve(static_cast<size_t>(wide_count));
        for (int i = 0; i < wide_count; ++i) {
            const int size = WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, nullptr, 0, nullptr, nullptr);
            std::string utf8(size > 1 ? static_cast<size_t>(size - 1) : 0u, '\0');
            if (size > 1) {
                WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, &utf8[0], size, nullptr, nullptr);
            }
            args.push_back(std::move(utf8));
            secure_clear(utf8);
            secure_wipe(wide[i], std::wcslen(wide[i]) * sizeof(wchar_t));
        }
        LocalFree(wide);
    }
#endif
    if (args.empty()) {
        args.reserve(static_cast<size_t>(argc > 0 ? argc : 1));
        for (int i = 0; i < argc; ++i) {
            args.emplace_back(argv[i]);
        }
    }
    for (int i = 1; i < argc; ++i) {
        secure_wipe(argv[i], std::strlen(argv[i]));
    }
    return args;
}

void print_version(std::ostream& out)
{
    out << VG_PROGRAM_NAME << " v" << VG_VERSION_STRING << "\n";
}

void print_main_usage(std::ostream& out)
{
    out << VG_PROGRAM_NAME " v" VG_VERSION_STRING " - GPU accelerated vanity key generator\n"
           "\n"
           "Usage: vanity-generator <command> [options]\n"
           "\n"
           "Commands:\n"
           "  gpg      OpenPGP (GnuPG) Ed25519 key with a vanity fingerprint\n"
           "  eth      Ethereum address with a vanity prefix, middle and/or suffix (alias: ethereum)\n"
           "  tron     TRON (TRX) address with a vanity prefix, middle and/or suffix\n"
           "  sol      Solana address with an optional vanity pattern (alias: solana)\n"
           "  ton      TON wallet address with an optional vanity pattern (V5R1 or V4R2)\n"
           "  onion    Tor v3 onion address with a vanity prefix, middle and/or suffix (alias: tor)\n"
           "  verify   check an eth, tron, sol, ton or onion result offline on the CPU\n"
           "  monitor  live GPU hardware view: board power, voltage, temperature, clocks\n"
           "  help     show the help of a command, for example: vanity-generator help eth\n"
           "  version  print the version\n"
           "\n"
           "Options:\n"
           "  --devices        list all OpenCL and CUDA devices and exit\n"
           "  --version, -V    print the version and exit\n";
    print_gpu_usage(out);
    out << "\n"
           "Run \"vanity-generator <command> --help\" for the options of a command.\n";
}

int run(std::vector<std::string>& args)
{
    for (size_t i = 1; i < args.size(); ++i) {
        for (unsigned char c : args[i]) {
            if (c < 0x20 || c == 0x7F) {
                std::cerr << "error: command-line arguments cannot contain control characters\n";
                return 2;
            }
        }
        if (args[i] == "--passphrase") {
            ++i;
            continue;
        }
        if (args[i] == "--version" || args[i] == "-V") {
            print_version(std::cout);
            return 0;
        }
    }
    size_t command_index = 1;
    while (command_index < args.size() && (args[command_index] == "--opencl" || args[command_index] == "--force")) {
        ++command_index;
    }
    if (command_index >= args.size()) {
        print_main_usage(std::cerr);
        return 2;
    }
    const std::string command = canonical_command(args[command_index]);
    if (command == "--devices") {
        print_gpu_devices(std::cout);
        return 0;
    }
    if (command == "version") {
        print_version(std::cout);
        return 0;
    }
    if (command == "help" || command == "--help" || command == "-h") {
        if (command_index + 1 >= args.size()) {
            print_main_usage(std::cout);
            return 0;
        }
        const std::string topic = canonical_command(args[command_index + 1]);
        if (topic == "gpg") {
            print_gpg_usage(std::cout);
            print_ui_usage(std::cout);
        } else if (topic == "eth") {
            print_eth_usage(std::cout);
            print_ui_usage(std::cout);
        } else if (topic == "tron") {
            print_tron_usage(std::cout);
            print_ui_usage(std::cout);
        } else if (topic == "sol") {
            print_sol_usage(std::cout);
            print_ui_usage(std::cout);
        } else if (topic == "ton") {
            print_ton_usage(std::cout);
            print_ui_usage(std::cout);
        } else if (topic == "onion") {
            print_onion_usage(std::cout);
            print_ui_usage(std::cout);
        } else if (topic == "monitor") {
            print_monitor_usage(std::cout);
        } else if (topic == "verify") {
            print_verify_usage(std::cout);
        } else if (topic == "benchmark" || topic == "--benchmark" || topic == "-b") {
            print_benchmark_usage(std::cout);
        } else {
            std::cerr << "error: unknown help topic\n\n";
            print_main_usage(std::cerr);
            return 2;
        }
        return 0;
    }
    std::vector<std::string> sub;
    sub.reserve(args.size());
    sub.push_back(args[0] + " " + command);
    for (size_t i = 1; i < args.size(); ++i) {
        if (i == command_index) {
            continue;
        }
        sub.push_back(std::move(args[i]));
        secure_clear(args[i]);
    }
    int result = 2;
    if (command == "verify") {
        result = verify_main(sub);
    } else if (command == "--benchmark" || command == "-b" || (is_generator(command) && benchmark_requested(sub))) {
        result = benchmark_main(sub, command);
    } else if (is_generator(command) || command == "monitor") {
        std::string error;
        if (!extract_ui_options(sub, global_ui_options(), error)) {
            std::cerr << "error: " << error << "\n";
        } else if (command == "gpg") {
            result = gpg_main(sub);
        } else if (command == "eth") {
            result = eth_main(sub);
        } else if (command == "tron") {
            result = tron_main(sub);
        } else if (command == "sol") {
            result = sol_main(sub);
        } else if (command == "ton") {
            result = ton_main(sub);
        } else if (command == "onion") {
            result = onion_main(sub);
        } else {
            result = monitor_main(sub);
        }
    } else {
        std::cerr << "error: unknown command\n\n";
        print_main_usage(std::cerr);
    }
    for (std::string& item : sub) {
        secure_clear(item);
    }
    return result;
}

}

int main(int argc, char** argv)
{
    secure_harden_process();
#if defined(_WIN32)
    SetConsoleOutputCP(CP_UTF8);
#endif
    std::vector<std::string> args = collect_arguments(argc, argv);
    const int code = run(args);
    for (std::string& item : args) {
        secure_clear(item);
    }
    secure_scrub_stack();
    return code;
}

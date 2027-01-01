#include "options.h"
#include "benchmark.h"

#include <algorithm>
#include <charconv>
#include <limits>
#include <ostream>
#include <stdexcept>

#include "../common/command.h"
#include "../common/ui_options.h"

namespace {

namespace fs = std::filesystem;
using benchmark::Case;

const auto cases = [] {
    const std::vector<Case> basic{
        {"eth", "eth", "--prefix", "8888888888888888", "88"},
        {"tron", "tron", "--suffix", "888888888888", "88"},
        {"tron-prefix", "tron", "--prefix", "TA8888888888", ""},
        {"sol", "sol", "--suffix", "888888888888", "88"},
        {"ton", "ton", "--suffix", "888888888888", "88"},
        {"onion", "onion", "--prefix", "aaaaaaaaaaaaaa", "aa"},
        {"gpg", "gpg", "--prefix", "8888888888888888", "8888"}
    };
    auto result = basic;
    for (auto item : basic) {
        if (item.command == "gpg" || item.command == "onion" || item.name != item.command) {
            continue;
        }
        item.words = 12;
        item.name += "-bip39";
        item.short_pattern.clear();
        result.push_back(item);
        if (item.command == "ton") {
            item.name = "ton-native";
            item.words = 24;
            result.push_back(item);
        }
    }
    return result;
}();

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::invalid_argument(message);
    }
}

int number(const std::string& value, int minimum, int maximum, const char* message)
{
    int n = 0;
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, n);
    check(result.ec == std::errc{} && result.ptr == end && n >= minimum && n <= maximum, message);
    return n;
}

Case select_case(const std::string& value)
{
    const auto name = canonical_command(value);
    const auto it = std::find_if(cases.begin(), cases.end(), [&](const auto& item) { return item.name == name; });
    check(it != cases.end(), "unknown benchmark case");
    return *it;
}

fs::path full_path(const std::string& value)
{
    std::error_code ec;
    auto path = fs::absolute(fs::path(std::u8string(value.begin(), value.end())), ec);
    check(!ec && path.has_filename(), "invalid benchmark path");
    return path;
}

void set_mode(Case& item, const std::string& mode, int words, const std::string& scheme)
{
    check(!item.words && item.name == item.command, "select one command before setting its mode");
    if (mode == "key") {
        check(!words && scheme.empty(), "word count and mnemonic type require --mode mnemonic");
        return;
    }
    check(mode == "mnemonic" && item.command != "onion" && item.command != "gpg",
          "choose --mode key or --mode mnemonic for a supported wallet");
    check(scheme.empty() || (item.command == "ton" && (scheme == "bip39" || scheme == "ton")),
          "--mnemonic-type requires ton and a value of ton or bip39");
    item.words = words ? words : item.command == "ton" ? 24 : 12;
    const bool native = item.command == "ton" && (scheme == "ton" || (scheme.empty() && item.words == 24));
    check(!native || item.words == 24, "native TON requires 24 words");
    item.name += native ? "-native" : item.words == 24 ? "-bip39-24" : "-bip39";
    item.short_pattern.clear();
}

}

bool benchmark_requested(const std::vector<std::string>& args)
{
    for (size_t i = 1; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg == "--benchmark" || arg == "-b") {
            return true;
        }
        if (arg == "--passphrase" || arg == "--output" || arg == "--keypair" || arg == "--log" ||
            arg == "--uid" || arg == "--prefix" || arg == "--middle" || arg == "--suffix" || arg == "--pattern") {
            ++i;
        }
    }
    return false;
}

benchmark::Options benchmark::parse(const std::vector<std::string>& args, const std::string& command)
{
    Options result;
    std::string backend, mode, scheme, log;
    int words = 0;
    bool timed = false, repeated = false, opencl = false, force = false;
    bool flag_seen = !is_generator(command);
    if (!flag_seen) {
        result.cases.push_back(select_case(command));
    }
    for (size_t i = 1; i < args.size(); ++i) {
        const auto& arg = args[i];
        auto value = [&]() -> const std::string& {
            check(has_option_value(args, i) && args[i + 1] != "-b", "missing benchmark option value");
            return args[++i];
        };
        if (arg == "-h" || arg == "--help") {
            result.help = true;
            return result;
        } else if (arg == "--benchmark" || arg == "-b") {
            check(!flag_seen, "specify --benchmark or -b only once");
            flag_seen = true;
        } else if (arg == "--case") {
            result.cases.push_back(select_case(value()));
        } else if (arg == "--seconds" || arg == "--duration") {
            check(!timed, "choose one duration with --seconds or --duration");
            timed = true;
            double seconds = 0;
            if (arg == "--seconds") {
                result.seconds = number(value(), 1, 86400, "expected 1 to 86400 seconds");
            } else {
                check(parse_duration(value(), seconds) && seconds <= 86400, "expected a positive duration up to 1d");
                result.seconds = static_cast<int>(seconds);
            }
        } else if (arg == "--runs") {
            check(!repeated, "specify --runs only once");
            repeated = true;
            result.runs = number(value(), 1, 10000, "expected 1 to 10000 runs");
        } else if (arg == "--device") {
            result.device = number(value(), 0, std::numeric_limits<int>::max(), "invalid device index");
        } else if (arg == "--threads") {
            const auto& count = value();
            number(count, 1, 256, "expected 1 to 256 threads");
            result.extra.insert(result.extra.end(), {"--threads", count});
        } else if (arg == "--backend") {
            check(backend.empty(), "specify --backend only once");
            backend = value();
            check(backend == "cuda" || backend == "opencl" || backend == "both" || backend == "auto",
                  "expected --backend auto, cuda, opencl or both");
        } else if (arg == "--opencl") {
            opencl = true;
        } else if (arg == "--force") {
            force = true;
        } else if (arg == "--mode") {
            check(mode.empty(), "specify --mode only once");
            mode = value();
        } else if (arg == "--words") {
            const auto& count = value();
            check(!words && (count == "12" || count == "24"), "specify --words once with 12 or 24");
            words = count == "12" ? 12 : 24;
        } else if (arg == "--mnemonic-type") {
            check(scheme.empty(), "specify --mnemonic-type only once");
            scheme = value();
        } else if (arg == "--log") {
            check(log.empty(), "specify --log only once");
            log = value();
        } else if (arg == "--latency") {
            result.latency = true;
        } else if (arg == "--csv") {
            result.csv = true;
        } else if (arg == "--ui") {
            check(value() == "plain", "benchmarks use --ui plain");
        } else if (arg == "--voltage") {
            check(value() == "off", "benchmarks use --voltage off");
        } else if (!arg.empty() && arg.front() != '-') {
#if defined(_WIN32)
            const bool executable = ascii_lower(arg).ends_with(".exe");
#else
            const bool executable = arg.find('/') != arg.npos;
#endif
            if (executable) {
                const auto path = full_path(arg);
                std::error_code ec;
                check(fs::is_regular_file(path, ec), "benchmark executable not found");
                result.builds.push_back(path);
            } else {
                result.cases.push_back(select_case(arg));
            }
        } else {
            throw std::invalid_argument("unsupported benchmark option. Patterns and key output are managed automatically");
        }
    }
    check(result.builds.empty() || result.builds.size() == 2, "supply both executable paths or neither");
    if (!result.builds.empty()) {
        result.csv = true;
        if (!repeated) {
            result.runs = 3;
        }
    }
    check(!force || opencl, "--force requires --opencl");
    check(!opencl || backend.empty(), "choose --backend or --opencl, not both");
    if (opencl) {
        backend = "opencl";
        result.force_opencl = force;
    } else if (backend.empty()) {
        backend = result.builds.empty() ? "auto" : "both";
    }
    if (backend == "both") {
        result.backends = {"cuda", "opencl"};
    } else {
        result.backends = {backend};
    }
    if (!mode.empty() || words || !scheme.empty()) {
        check(result.cases.size() == 1, "select one command for --mode, --words or --mnemonic-type");
        set_mode(result.cases.front(), mode, words, scheme);
    }
    if (result.cases.empty()) {
        if (result.latency) {
            for (const char* name : {"eth", "tron", "onion", "gpg", "sol", "ton"}) {
                result.cases.push_back(select_case(name));
            }
        } else {
            result.cases = cases;
        }
    }
    for (const auto& item : result.cases) {
        check(!result.latency || !item.short_pattern.empty(), "no latency test for this case");
    }
    if (!log.empty()) {
        check(result.builds.empty() && result.cases.size() == 1 && result.backends.size() == 1 && result.runs == 1 && !result.latency,
              "--log requires one throughput run on one backend");
        const auto path = full_path(log).u8string();
        result.extra.insert(result.extra.end(), {"--log", std::string(path.begin(), path.end())});
    }
    return result;
}

void print_benchmark_usage(std::ostream& out)
{
    out << "Usage: vanity-generator --benchmark [case] [options]\n"
           "       vanity-generator <command> -b [options]\n"
           "       vanity-generator -b <baseline-path> <candidate-path> [options]\n"
           "\n"
           "  --benchmark, -b    run all cases, or select one or more with --case\n"
           "  --case <name>      eth, tron, tron-prefix, sol, ton, onion, gpg, eth-bip39,\n"
           "                     tron-bip39, sol-bip39, ton-bip39 or ton-native\n"
           "  --duration <time>  time per search, default 10s. Also accepts --seconds <n>\n"
           "  --runs <n>         report the median of n runs, default 1\n"
           "  --backend <name>   auto (default), cuda, opencl or both. Also accepts --opencl --force\n"
           "  --device <index>   GPU index on the selected backend, default 0\n"
           "  --threads <n>      CPU worker count, default automatic\n"
           "  --mode mnemonic    test one wallet command with --words 12 or 24 and optional\n"
           "                     --mnemonic-type ton or bip39 for TON\n"
           "  --latency          time a short search through export and exit after one warmup\n"
           "                     (eth, tron, sol, ton, onion and gpg only)\n"
           "  --csv              print results and individual samples as CSV\n"
           "  --log <file>       record telemetry for one throughput run\n"
           "\n"
           "Without paths, benchmarks use this build. Comparing two trusted builds alternates\n"
           "their order and defaults to both backends, three runs and CSV. Test keys are\n"
           "discarded. Press Ctrl+C to stop.\n";
}

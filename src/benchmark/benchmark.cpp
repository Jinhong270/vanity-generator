#include "benchmark.h"
#include "options.h"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <csignal>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string_view>

#include "../common/format.h"
#include "../common/process.h"
#include "../common/render.h"
#include "../common/secure.h"
#include "../common/session.h"
#include "../common/term.h"

namespace {

namespace fs = std::filesystem;
using benchmark::Case;
using benchmark::Options;
using Clock = std::chrono::steady_clock;

void handle_signal(int)
{
    request_stop();
}

fs::path current_build()
{
#if defined(_WIN32)
    std::wstring path(32768, 0);
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!size || size >= path.size()) {
        throw std::runtime_error("cannot locate the current executable");
    }
    path.resize(size);
    return path;
#else
    return fs::read_symlink("/proc/self/exe");
#endif
}

struct Workspace {
    fs::path path;

    Workspace()
    {
        std::array<uint8_t, 16> random;
        secure_random(random.data(), random.size());
        path = fs::temp_directory_path() / ("vg-benchmark-" + to_hex(random.data(), random.size(), true));
        const auto name = path.u8string();
        std::string error;
        if (!create_private_directory(std::string(name.begin(), name.end()), true, error)) {
            throw std::runtime_error("cannot create a private benchmark directory: " + error);
        }
    }

    ~Workspace()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
        if (ec) {
            std::cerr << "warning: could not remove benchmark directory " << path.filename().string() << "\n";
        }
    }

    Workspace(const Workspace&) = delete;
    Workspace& operator=(const Workspace&) = delete;
};

struct Device {
    std::string name;
    std::string backend;
};

double parse_rate(std::string_view line)
{
    const auto start = line.find("avg ");
    if (start == line.npos) {
        return 0;
    }
    line.remove_prefix(start + 4);
    double value = 0;
    const auto parsed = std::from_chars(line.data(), line.data() + line.size(), value);
    if (parsed.ec != std::errc{} || !std::isfinite(value) || value <= 0) {
        return 0;
    }
    line.remove_prefix(parsed.ptr - line.data());
    if (line.starts_with(' ')) {
        line.remove_prefix(1);
    }
    constexpr std::string_view units[] = {"H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"};
    for (const auto unit : units) {
        if (line.starts_with(unit)) {
            return value;
        }
        value *= 1000;
    }
    return 0;
}

double check_output(std::string_view text, const std::string& backend, Device& device, bool latency, double elapsed)
{
    bool tested = false, completed = false;
    Device actual;
    double rate = 0;
    while (!text.empty()) {
        const auto end = text.find('\n');
        auto line = text.substr(0, end);
        text.remove_prefix(end == text.npos ? text.size() : end + 1);
        if (line.ends_with('\r')) {
            line.remove_suffix(1);
        }
        const auto first = line.find_first_not_of(' ');
        if (first == line.npos) {
            continue;
        }
        line.remove_prefix(first);
        constexpr std::string_view device_label = "device       : ";
        if (line.starts_with(device_label)) {
            line.remove_prefix(device_label.size());
            const auto pos = line.rfind(" (");
            if (pos != line.npos) {
                actual.name = line.substr(0, pos);
                const auto details = line.substr(pos + 2);
                if (details.starts_with("CUDA,")) {
                    actual.backend = "cuda";
                } else if (details.starts_with("OpenCL,")) {
                    actual.backend = "opencl";
                }
            }
        } else if (line == "self-test    : passed") {
            tested = true;
        } else if (line.starts_with(latency ? "1 match(es) in " : "0 match(es) in ")) {
            completed = true;
        } else if (line.starts_with("SPEED ")) {
            rate = parse_rate(line);
        } else if (line.starts_with("warning: discarded") || line.starts_with("private key :") ||
                   line.starts_with("mnemonic    :") || line.starts_with("-----BEGIN PGP PRIVATE KEY")) {
            throw std::runtime_error("benchmark failed its output checks");
        } else if (line.starts_with("warning: telemetry log disabled")) {
            throw std::runtime_error("could not write the requested telemetry log");
        }
    }
    if (!tested || !completed || actual.backend.empty() || actual.name.empty()) {
        throw std::runtime_error("missing device, self-test or expected match count");
    }
    if (backend != "auto" && backend != actual.backend) {
        throw std::runtime_error("the requested GPU backend was not used");
    }
    if (!device.name.empty() && (actual.name != device.name || actual.backend != device.backend)) {
        throw std::runtime_error("benchmark runs used different GPUs or backends");
    }
    device = actual;
    if (!latency && !(rate > 0)) {
        throw std::runtime_error("no completed work was measured. Try a longer --duration");
    }
    return latency ? elapsed : rate;
}

double measure(const Options& options, const Case& item, const std::string& backend,
               const fs::path& exe, const Workspace& workspace, Device& device)
{
    if (stop_requested()) {
        throw std::runtime_error("benchmark interrupted");
    }
    const auto output = item.command == "onion" ? "keys" : "result.secret";
    std::vector<std::string> args{
        item.command, item.part, options.latency ? item.short_pattern : item.pattern,
        "--device", std::to_string(options.device), "--duration", std::to_string(options.seconds) + "s",
        "--ui", "plain", "--voltage", "off", "--output", output
    };
    if (item.command != "onion") {
        args.push_back("--hide-secret");
    }
    if (item.words) {
        args.insert(args.end(), {"--mode", "mnemonic", "--words", std::to_string(item.words)});
        if (item.command == "ton") {
            args.insert(args.end(), {"--mnemonic-type", item.name == "ton-native" ? "ton" : "bip39"});
        }
    }
    if (backend == "opencl") {
        args.push_back("--opencl");
        if (options.force_opencl) {
            args.push_back("--force");
        }
    }
    args.insert(args.end(), options.extra.begin(), options.extra.end());
    std::string text;
    WipeGuard guard(text);
    const auto start = Clock::now();
    const bool success = capture_process(exe, args, workspace.path, text,
                                         (options.seconds + 240u) * 1000u, true, stop_requested);
    const double elapsed = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    std::error_code ec;
    fs::remove_all(workspace.path / output, ec);
    if (ec) {
        throw std::runtime_error("could not remove benchmark key output");
    }
    if (!success) {
        if (stop_requested()) {
            throw std::runtime_error("benchmark interrupted");
        }
        const auto start_error = text.find("error: ");
        if (start_error != text.npos && text.find("private key :") == text.npos && text.find("mnemonic    :") == text.npos) {
            const auto detail = text.substr(start_error + 7, 512);
            throw std::runtime_error(detail.substr(0, detail.find_first_of("\r\n")));
        }
        throw std::runtime_error("benchmark process failed or timed out");
    }
    return check_output(text, backend, device, options.latency, elapsed);
}

double median(std::vector<double> values)
{
    std::sort(values.begin(), values.end());
    const size_t mid = values.size() / 2;
    return (values[mid] + values[(values.size() - 1) / 2]) / 2;
}

void write_csv_field(const std::string& value)
{
    std::cout << '"';
    for (const char c : value) {
        if (c == '"') {
            std::cout << '"';
        }
        std::cout << c;
    }
    std::cout << '"';
}

void run_case(const Options& options, const std::string& backend, const Case& item,
              const std::vector<std::unique_ptr<Workspace>>& workspaces)
{
    const bool comparing = options.builds.size() == 2;
    const bool interactive = term::stderr_is_tty();
    std::array<std::vector<double>, 2> samples;
    Device device;
    for (int run = options.latency ? -1 : 0; run < options.runs; ++run) {
        for (size_t i = 0; i < options.builds.size(); ++i) {
            const size_t index = comparing && run % 2 ? 1 - i : i;
            std::string progress = "[" + backend + "] " + item.name;
            if (comparing) {
                progress += index ? " candidate" : " baseline";
            }
            if (run == -1) {
                progress += " warmup";
            } else {
                progress += " " + std::to_string(run + 1) + "/" + std::to_string(options.runs);
            }
            std::cerr << progress << (interactive ? " ..." : "\n");
            const double value = measure(options, item, backend, options.builds[index], *workspaces[index], device);
            if (interactive) {
                std::cerr << '\r' << std::string(progress.size() + 4, ' ') << '\r';
            }
            if (run >= 0) {
                samples[index].push_back(value);
            }
        }
    }
    const double first = median(samples[0]);
    if (options.csv) {
        write_csv_field(device.name);
        std::cout << ',' << device.backend << ',' << item.name << ',' << (options.latency ? "ms" : "H/s")
                  << ',' << std::fixed << std::setprecision(3) << first;
        if (comparing) {
            const double second = median(samples[1]);
            std::cout << ',' << second << ',' << std::setprecision(4) << (options.latency ? first / second : second / first);
        }
        for (size_t i = 0; i < options.builds.size(); ++i) {
            std::cout << std::setprecision(3);
            for (size_t j = 0; j < samples[i].size(); ++j) {
                std::cout << (j ? ' ' : ',') << samples[i][j];
            }
        }
    } else {
        std::ostringstream value;
        if (options.latency) {
            value << std::fixed << std::setprecision(2) << first << " ms";
        } else {
            value << format_rate(first);
        }
        std::cout << std::left << std::setw(16) << item.name << std::setw(10) << (device.backend == "cuda" ? "CUDA" : "OpenCL")
                  << std::setw(16) << value.str() << device.name;
    }
    std::cout << std::endl;
}

}

int benchmark_main(const std::vector<std::string>& args, const std::string& command)
{
    try {
        auto options = benchmark::parse(args, command);
        if (options.help) {
            print_benchmark_usage(std::cout);
            return 0;
        }
        if (options.builds.empty()) {
            options.builds.push_back(current_build());
        }
        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);
#if defined(SIGBREAK)
        std::signal(SIGBREAK, handle_signal);
#endif
        std::vector<std::unique_ptr<Workspace>> workspaces;
        for (size_t i = 0; i < options.builds.size(); ++i) {
            workspaces.push_back(std::make_unique<Workspace>());
        }
        if (options.csv) {
            std::cout << "device,backend,case,unit," << (options.builds.size() == 1 ? "median,runs" :
                         "baseline,candidate,speedup,baseline_runs,candidate_runs") << std::endl;
        } else {
            std::cout << "GPU benchmark - " << options.seconds << "s " << (options.latency ? "limit" : "per run");
            if (options.runs > 1) {
                std::cout << ", median of " << options.runs << " runs";
            }
            std::cout << "\n\n" << std::left << std::setw(16) << "CASE" << std::setw(10) << "BACKEND"
                      << std::setw(16) << (options.latency ? "LATENCY" : "SPEED") << "DEVICE\n" << std::flush;
        }
        for (const auto& backend : options.backends) {
            for (const auto& item : options.cases) {
                run_case(options, backend, item, workspaces);
            }
        }
        return 0;
    } catch (const std::invalid_argument& error) {
        std::cerr << "error: " << error.what() << "\nRun \"vanity-generator --benchmark --help\" for usage.\n";
        return 2;
    } catch (const std::exception& error) {
        if (term::stderr_is_tty()) {
            std::cerr << '\n';
        }
        std::cerr << "error: " << error.what() << "\n";
        return 1;
    }
}

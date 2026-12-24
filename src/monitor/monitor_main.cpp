#include "monitor_main.h"

#include <chrono>
#include <csignal>
#include <iostream>
#include <thread>

#include "../common/session.h"
#include "../common/ui_options.h"

namespace {

void handle_signal(int)
{
    request_stop();
}

bool parse_index(const std::string& text, int& out)
{
    if (text.empty() || text.size() > 4) {
        return false;
    }
    int value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10 + (c - '0');
    }
    out = value;
    return true;
}

}

void print_monitor_usage(std::ostream& out)
{
    out << "Usage: vanity-generator monitor [options]\n"
           "\n"
           "Live hardware view of an NVIDIA GPU: board power, GPU voltage, temperature, clocks, load\n"
           "and memory. It reads the same telemetry as the dashboard of the generators but does not\n"
           "run any search, so it is also a quick way to see what your driver reports.\n"
           "\n"
           "Options:\n"
           "  --device <n>       GPU index as listed by nvidia-smi, default 0\n"
           "  --help             show this text\n";
    print_ui_usage(out);
}

int monitor_main(const std::vector<std::string>& args)
{
    int device = 0;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--help" || arg == "-h") {
            print_monitor_usage(std::cout);
            return 0;
        }
        if (arg == "--device") {
            if (i + 1 >= args.size() || !parse_index(args[i + 1], device)) {
                std::cerr << "error: invalid value for --device\n";
                return 2;
            }
            ++i;
        } else {
            std::cerr << "error: unknown argument: " << arg << "\n\n";
            print_monitor_usage(std::cerr);
            return 2;
        }
    }

    std::string error;
    if (!validate_output_paths({}, {}, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }
    SessionConfig config;
    config.command = "monitor";
    config.mode = "live hardware view";
    config.hardware_only = true;
    config.device_index = device;
    config.ui = global_ui_options();

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    Session session(config);
    if (!session.start()) {
        std::cerr << "error: " << session.error() << " (NVML is installed with the NVIDIA driver)\n";
        return 1;
    }
    while (!stop_requested()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    session.finish(false);
    return 0;
}

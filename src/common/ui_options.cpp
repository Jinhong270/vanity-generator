#include "ui_options.h"

#include <ostream>
#include <utility>

#include "secure.h"

namespace {

bool parse_uint(const std::string& s, unsigned long long& out)
{
    if (s.empty() || s.size() > 12) {
        return false;
    }
    unsigned long long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
        v = v * 10 + static_cast<unsigned long long>(c - '0');
    }
    out = v;
    return true;
}

}

bool parse_duration(const std::string& text, double& seconds)
{
    if (text.empty()) {
        return false;
    }
    unsigned long long v = 0;
    if (text.find(':') != std::string::npos) {
        double total = 0.0;
        int parts = 0;
        size_t pos = 0;
        for (;;) {
            const size_t colon = text.find(':', pos);
            const std::string piece = text.substr(pos, colon == std::string::npos ? std::string::npos : colon - pos);
            if (!parse_uint(piece, v)) {
                return false;
            }
            total = total * 60.0 + static_cast<double>(v);
            ++parts;
            if (colon == std::string::npos) {
                break;
            }
            pos = colon + 1;
        }
        if (parts < 2 || parts > 3 || total <= 0.0) {
            return false;
        }
        seconds = total;
        return true;
    }
    double scale = 1.0;
    std::string digits = text;
    const char unit = text.back();
    if (unit < '0' || unit > '9') {
        if (unit == 's' || unit == 'S') {
            scale = 1.0;
        } else if (unit == 'm' || unit == 'M') {
            scale = 60.0;
        } else if (unit == 'h' || unit == 'H') {
            scale = 3600.0;
        } else if (unit == 'd' || unit == 'D') {
            scale = 86400.0;
        } else {
            return false;
        }
        digits.pop_back();
    }
    if (!parse_uint(digits, v) || v == 0) {
        return false;
    }
    seconds = static_cast<double>(v) * scale;
    return true;
}

bool extract_ui_options(std::vector<std::string>& args, UiOptions& options, std::string& error)
{
    std::vector<std::string> kept;
    kept.reserve(args.size());
    bool ok = true;
    if (!args.empty()) {
        kept.push_back(std::move(args[0]));
    }
    for (size_t i = 1; ok && i < args.size(); ++i) {
        const std::string& arg = args[i];
        auto take = [&](std::string& target) -> bool {
            if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].starts_with("--") || args[i + 1] == "-h") {
                error = "missing value for " + arg;
                return false;
            }
            target = args[++i];
            return true;
        };
        std::string text;
        if (arg == "--ui") {
            if (!take(text)) {
                ok = false;
            } else if (text == "auto") {
                options.mode = UiMode::Auto;
            } else if (text == "dashboard") {
                options.mode = UiMode::Dashboard;
            } else if (text == "plain") {
                options.mode = UiMode::Plain;
            } else {
                error = "invalid value for --ui: " + text + " (expected auto, dashboard or plain)";
                ok = false;
            }
        } else if (arg == "--refresh") {
            unsigned long long value = 0;
            if (!take(text)) {
                ok = false;
            } else if (!parse_uint(text, value) || value < 100 || value > 5000) {
                error = "invalid value for --refresh: " + text + " (expected 100 to 5000 milliseconds)";
                ok = false;
            } else {
                options.refresh_ms = static_cast<int>(value);
            }
        } else if (arg == "--no-color") {
            options.color = false;
        } else if (arg == "--ascii") {
            options.unicode = 0;
        } else if (arg == "--unicode") {
            options.unicode = 1;
        } else if (arg == "--voltage") {
            if (!take(text)) {
                ok = false;
            } else if (text == "auto") {
                options.voltage_probe = true;
            } else if (text == "off") {
                options.voltage_probe = false;
            } else {
                error = "invalid value for --voltage: " + text + " (expected auto or off)";
                ok = false;
            }
        } else if (arg == "--duration") {
            if (!take(text)) {
                ok = false;
            } else if (!parse_duration(text, options.duration_seconds)) {
                error = "invalid value for --duration: " + text + " (expected seconds, 90s, 15m, 2h, 1d or HH:MM:SS)";
                ok = false;
            }
        } else if (arg == "--log") {
            if (!take(options.log_path)) {
                ok = false;
            }
        } else {
            kept.push_back(std::move(args[i]));
        }
    }
    if (ok) {
        for (std::string& item : args) {
            secure_clear(item);
        }
        args.swap(kept);
    }
    for (std::string& item : kept) {
        secure_clear(item);
    }
    return ok;
}

void print_ui_usage(std::ostream& out)
{
    out << "\n"
           "Display options (gpg, eth, tron, sol, ton, onion and monitor):\n"
           "  --ui <mode>        auto (default), dashboard or plain\n"
           "  --refresh <ms>     screen refresh interval, 100 to 5000, default 250\n"
           "  --no-color         disable colors (the NO_COLOR variable is honoured as well)\n"
           "  --ascii            draw with plain ASCII characters only\n"
           "  --unicode          draw with box and block characters even on a legacy console\n"
           "  --voltage <mode>   auto (default) or off; auto asks nvidia-smi for the GPU voltage\n"
           "  --duration <time>  stop after this running time: seconds, 90s, 15m, 2h, 1d or HH:MM:SS\n"
           "  --log <file>       append one telemetry row per second as CSV (never contains secrets)\n"
           "\n"
           "Dashboard keys:\n"
           "  1 2 3   overview, hardware, search      Tab / arrows   next or previous view\n"
           "  h       help                            p   pause or resume      q   quit\n";
}

UiOptions& global_ui_options()
{
    static UiOptions options;
    return options;
}

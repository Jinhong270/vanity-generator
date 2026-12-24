#include "ui_options.h"

#include <filesystem>
#include <ostream>
#include <string_view>
#include <utility>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

#include "secure.h"

namespace {

#if defined(_WIN32)
bool safe_filename(const std::filesystem::path& file)
{
    auto name = file.filename().wstring();
    if (name.empty() || name.back() == L'.' || name.back() == L' ' || name.find_first_of(L"<>:\"|?*") != name.npos) {
        return false;
    }
    name = name.substr(0, name.find(L'.'));
    while (!name.empty() && name.back() == L' ') {
        name.pop_back();
    }
    for (auto& c : name) {
        if (c >= L'a' && c <= L'z') {
            c -= L'a' - L'A';
        }
    }
    if (name.size() == 4 && (name.starts_with(L"COM") || name.starts_with(L"LPT"))) {
        return std::wstring_view(L"0123456789\u00b9\u00b2\u00b3").find(name.back()) == name.npos;
    }
    return name != L"CON" && name != L"AUX" && name != L"PRN" && name != L"NUL" && name != L"CONIN$" && name != L"CONOUT$";
}
#endif

bool same_file(const std::filesystem::path& first, const std::filesystem::path& second)
{
#if defined(_WIN32)
    if (CompareStringOrdinal(first.c_str(), -1, second.c_str(), -1, TRUE) == CSTR_EQUAL) {
        return true;
    }
#endif
    std::error_code ec;
    return first == second || std::filesystem::equivalent(first, second, ec);
}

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

bool has_option_value(const std::vector<std::string>& args, std::size_t i, bool allow_empty)
{
    return i + 1 < args.size() && (allow_empty || !args[i + 1].empty()) && !args[i + 1].starts_with("--") && args[i + 1] != "-h";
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
            if (!has_option_value(args, i)) {
                error = "missing value for " + arg;
                return false;
            }
            target = args[++i];
            return true;
        };
        std::string text;
        if (arg == "--passphrase") {
            if (!has_option_value(args, i, true)) {
                error = "missing value for --passphrase";
                ok = false;
            } else {
                kept.push_back(std::move(args[i]));
                kept.push_back(std::move(args[++i]));
            }
        } else if (arg.starts_with("--passphrase=") || arg.starts_with("--ask-passphrase=")) {
            error = "use --ask-passphrase or supply a separate value after --passphrase";
            ok = false;
        } else if (arg == "--ui") {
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
            if (!options.log_path.empty()) {
                error = "--log was specified more than once";
                ok = false;
            } else if (!take(options.log_path)) {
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

bool validate_output_paths(const std::string& output, const std::string& keypair, std::string& error, bool output_directory)
{
    namespace fs = std::filesystem;
    std::vector<fs::path> paths;
    const auto& log = global_ui_options().log_path;
    for (const auto* name : {&output, &keypair, &log}) {
        if (name->empty()) {
            continue;
        }
        const bool directory = output_directory && name == &output;
        const fs::path file(std::u8string(name->begin(), name->end()));
#if defined(_WIN32)
        if (!directory && !safe_filename(file)) {
            error = "choose an ordinary file for --output, --keypair and --log";
            return false;
        }
#endif
        std::error_code ec;
        if (name == &keypair && fs::exists(file, ec)) {
            error = "the keypair file already exists. Choose an unused path";
            return false;
        }
        if (!directory && name != &log &&
            (ec || (!file.parent_path().empty() && !fs::is_directory(file.parent_path(), ec)) || fs::is_directory(file, ec))) {
            error = "invalid output path. Choose a file in an existing directory";
            return false;
        }
        auto path = fs::absolute(file, ec);
        if (!ec) {
            path = fs::weakly_canonical(path, ec);
        }
        if (ec || path.empty()) {
            error = "cannot resolve the output path";
            return false;
        }
        for (const auto& other : paths) {
            if (same_file(path, other)) {
                error = "--output, --keypair and --log require separate files";
                return false;
            }
        }
        paths.push_back(path);
    }
    return true;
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

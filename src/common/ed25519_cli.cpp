#include "ed25519_cli.h"

#include <charconv>
#include <filesystem>
#include <string_view>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

#include "ui_options.h"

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

}

bool Ed25519Options::parse_option(std::vector<std::string>& args, size_t& i, uint32_t last_index, std::string& error)
{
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
    auto take_literal = [&](std::string& target) {
        const auto separator = arg.find('=');
        if (separator == std::string::npos) {
            return take(target);
        }
        if (!target.empty() || separator + 1 == arg.size()) {
            error = "expected one nonempty value for " + arg.substr(0, separator);
            return false;
        }
        target = arg.substr(separator + 1);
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
        help = true;
    } else if (arg == "--mode") {
        if (!take(text)) {
            return false;
        }
        if (text == "key") {
            mode = Ed25519Mode::Key;
        } else if (text == "mnemonic") {
            mode = Ed25519Mode::Mnemonic;
        } else {
            error = "invalid value for --mode: " + text + " (expected key or mnemonic)";
            return false;
        }
    } else if (arg == "--words") {
        if (words_set) {
            error = "--words was specified more than once";
            return false;
        }
        if (!take(text)) {
            return false;
        }
        if (text != "12" && text != "24") {
            error = "invalid value for --words: " + text + " (expected 12 or 24)";
            return false;
        }
        words = text == "12" ? 12u : 24u;
        words_set = true;
    } else if (arg == "--passphrase") {
        if (i + 1 >= args.size() || args[i + 1].starts_with("--") || args[i + 1] == "-h") {
            error = "missing value for --passphrase";
            return false;
        }
        if (passphrase_set) {
            error = "--passphrase was specified more than once";
            return false;
        }
        std::string& value = args[++i];
        passphrase.assign(value.data(), value.size());
        secure_clear(value);
        passphrase_set = true;
    } else if (arg == "--ask-passphrase") {
        ask_passphrase = true;
    } else if (arg == "--pattern" || arg.starts_with("--pattern=")) {
        if (!take_literal(pattern)) {
            return false;
        }
    } else if (arg == "--prefix" || arg.starts_with("--prefix=")) {
        if (!take_literal(prefix)) {
            return false;
        }
    } else if (arg == "--middle" || arg.starts_with("--middle=")) {
        if (!take_literal(middle)) {
            return false;
        }
    } else if (arg == "--middle-at") {
        if (!take_number(0, last_index)) {
            return false;
        }
        middle_at = static_cast<int>(number);
    } else if (arg == "--suffix" || arg.starts_with("--suffix=")) {
        if (!take_literal(suffix)) {
            return false;
        }
    } else if (arg == "--ignore-case") {
        ignore_case = true;
    } else if (arg == "--threads") {
        if (!take_number(1, 256)) {
            return false;
        }
        threads = number;
    } else if (arg == "--count") {
        if (!take_number(1, 1000000)) {
            return false;
        }
        count = number;
    } else if (arg == "--output") {
        if (!take(output)) {
            return false;
        }
    } else if (arg == "--keypair") {
        if (!take(keypair)) {
            return false;
        }
    } else if (arg == "--hide-secret") {
        hide_secret = true;
    } else if (arg == "--no-gpu-sweep") {
        gpu.no_gpu_sweep = true;
    } else if (arg == "--opencl") {
        gpu.opencl = true;
    } else if (arg == "--force") {
        gpu.force = true;
    } else if (arg == "--device") {
        if (!take_number(0, 1024)) {
            return false;
        }
        gpu.device = static_cast<int>(number);
    } else if (!arg.empty() && arg[0] != '-' && pattern.empty()) {
        pattern = arg;
    } else {
        error = arg.empty() ? "empty address pattern" : "unknown argument: " + arg;
        return false;
    }
    return true;
}

bool Ed25519Options::validate(std::string& error) const
{
    if (help) {
        return true;
    }
    if (!gpu.validate(error)) {
        return false;
    }
    if (mode == Ed25519Mode::Key) {
        if (words_set) {
            error = "--words only applies to --mode mnemonic";
            return false;
        }
        if (passphrase_set || ask_passphrase) {
            error = "a passphrase only applies to --mode mnemonic";
            return false;
        }
    }
    if (passphrase_set && ask_passphrase) {
        error = "use either --passphrase or --ask-passphrase";
        return false;
    }
    if (!pattern.empty() && (!prefix.empty() || !middle.empty() || !suffix.empty())) {
        error = "use either a pattern or --prefix/--middle/--suffix";
        return false;
    }
    if (middle_at >= 0 && middle.empty()) {
        error = "--middle-at requires --middle";
        return false;
    }
    if (!keypair.empty() && !output.empty()) {
        if (mode == Ed25519Mode::Key) {
            error = "use either --keypair or --output in key mode";
            return false;
        }
        if (keypair == output) {
            error = "--keypair and --output require different files";
            return false;
        }
    }
    if (!keypair.empty() && count != 1) {
        error = "--keypair requires --count 1";
        return false;
    }
    if (hide_secret && output.empty()) {
        if (mode == Ed25519Mode::Mnemonic) {
            error = "--hide-secret requires --output in mnemonic mode because --keypair omits the recovery phrase";
            return false;
        }
        if (keypair.empty()) {
            error = "--hide-secret requires --output or --keypair";
            return false;
        }
    }
    return true;
}

bool Ed25519Options::validate_output(std::string& error) const
{
    namespace fs = std::filesystem;
    std::vector<fs::path> paths;
    const auto& log = global_ui_options().log_path;
    for (const auto* name : {&output, &keypair, &log}) {
        if (name->empty()) {
            continue;
        }
        const fs::path file(std::u8string(name->begin(), name->end()));
#if defined(_WIN32)
        if (!safe_filename(file)) {
            error = "choose an ordinary file for --output, --keypair and --log";
            return false;
        }
#endif
        std::error_code ec;
        if (name == &keypair && fs::exists(file, ec)) {
            error = "the keypair file already exists. Choose an unused path";
            return false;
        }
        if (name != &log &&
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

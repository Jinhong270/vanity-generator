#include "onion_cli.h"

#include <ostream>

#include "../common/ui_options.h"
#include "onion_search.h"

namespace {

bool parse_number(const std::string& s, uint64_t& out)
{
    if (s.empty() || s.size() > 12) {
        return false;
    }
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    out = v;
    return true;
}

bool check_part(const std::string& s, const char* name, std::string& error)
{
    if (s.find_first_of("* ") != std::string::npos) {
        error = std::string("--") + name + " may only contain the characters a-z and 2-7";
        return false;
    }
    return true;
}

bool compose_pattern(OnionOptions& options, std::string& error)
{
    const bool parts = !options.prefix.empty() || !options.suffix.empty() || !options.middle.empty();
    if (!parts) {
        if (options.middle_at >= 0) {
            error = "--middle-at requires --middle";
            return false;
        }
        if (options.pattern.empty()) {
            error = "a pattern is required";
            return false;
        }
        return true;
    }
    if (!options.pattern.empty()) {
        error = "use either --pattern or --prefix/--middle/--suffix, not both";
        return false;
    }
    if (!check_part(options.prefix, "prefix", error) || !check_part(options.middle, "middle", error) ||
        !check_part(options.suffix, "suffix", error)) {
        return false;
    }
    const long p = static_cast<long>(options.prefix.size());
    const long m = static_cast<long>(options.middle.size());
    const long s = static_cast<long>(options.suffix.size());
    if (p + m + s > kOnionLength) {
        error = "prefix, middle and suffix together are longer than the 56 characters of an onion address";
        return false;
    }
    long at = p;
    if (m > 0) {
        const long low = p;
        const long high = kOnionLength - s - m;
        if (options.middle_at >= 0) {
            at = options.middle_at;
            if (at < low || at > high) {
                error = "--middle-at must be between " + std::to_string(low) + " and " + std::to_string(high) +
                        " for this prefix, middle and suffix";
                return false;
            }
        } else {
            at = (kOnionLength - m) / 2;
            if (at < low) {
                at = low;
            }
            if (at > high) {
                at = high;
            }
        }
    } else if (options.middle_at >= 0) {
        error = "--middle-at requires --middle";
        return false;
    }
    options.pattern = options.prefix + std::string(static_cast<size_t>(at - p), '*') + options.middle +
                      std::string(static_cast<size_t>(kOnionLength - s - (at + m)), '*') + options.suffix;
    return true;
}

}

bool parse_onion_options(std::vector<std::string>& args, OnionOptions& options, std::string& error)
{
    bool output_set = false;
    for (size_t i = 1; i < args.size(); ++i) {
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
        uint64_t number = 0;
        if (arg == "--help" || arg == "-h") {
            options.help = true;
        } else if (arg == "--pattern") {
            if (!take(options.pattern)) {
                return false;
            }
        } else if (arg == "--prefix") {
            if (!take(options.prefix)) {
                return false;
            }
        } else if (arg == "--suffix") {
            if (!take(options.suffix)) {
                return false;
            }
        } else if (arg == "--middle") {
            if (!take(options.middle)) {
                return false;
            }
        } else if (arg == "--middle-at") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number >= static_cast<uint64_t>(kOnionLength)) {
                error = "invalid value for --middle-at: " + text + " (expected 0 to 55)";
                return false;
            }
            options.middle_at = static_cast<int>(number);
        } else if (arg == "--output") {
            if (output_set) {
                error = "--output was specified more than once";
                return false;
            }
            if (!take(options.output)) {
                return false;
            }
            output_set = true;
        } else if (arg == "--count") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number == 0 || number > 1000000) {
                error = "invalid value for --count: " + text;
                return false;
            }
            options.count = static_cast<uint32_t>(number);
        } else if (arg == "--opencl") {
            options.gpu.opencl = true;
        } else if (arg == "--force") {
            options.gpu.force = true;
        } else if (arg == "--device") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number > 1024) {
                error = "invalid value for --device: " + text;
                return false;
            }
            options.gpu.device = static_cast<int>(number);
        } else if (arg == "--threads") {
            if (!take(text)) {
                return false;
            }
            if (!parse_number(text, number) || number == 0 || number > 256) {
                error = "invalid value for --threads: " + text;
                return false;
            }
            options.threads = static_cast<unsigned>(number);
        } else if (!arg.empty() && arg[0] != '-' && options.pattern.empty()) {
            options.pattern = arg;
        } else {
            error = "unknown argument: " + arg;
            return false;
        }
    }
    if (options.help) {
        return true;
    }
    if (!options.gpu.validate(error)) {
        return false;
    }
    if (options.output.empty()) {
        error = "--output must not be empty";
        return false;
    }
    return compose_pattern(options, error) && validate_output_paths(options.output, {}, error, true);
}

void print_onion_usage(std::ostream& out)
{
    out << "Usage: vanity-generator onion [pattern] [options]\n"
           "Alias: vanity-generator tor [pattern] [options]\n"
           "\n"
           "Searches for a Tor v3 onion service key whose address matches a pattern. An address is\n"
           "56 base32 characters (a-z and 2-7) followed by .onion and is derived from an Ed25519\n"
           "public key. Every match is saved as a ready to use Tor HiddenServiceDir, so no secret\n"
           "is printed to the console.\n"
           "\n"
           "Pattern: base32 characters and '*'. A single run of '*' is stretched to fill the 56\n"
           "characters; otherwise the pattern must be exactly 56 characters and each '*' then\n"
           "stands for one character. Upper case is accepted and a trailing .onion is ignored.\n"
           "Every v3 address ends with ad, id, qd or yd, so a suffix has to end that way.\n"
           "  myname*          address starts with myname\n"
           "  *aad             address ends with aad\n"
           "  abc*xyzqd        fixed start and fixed end\n"
           "\n"
           "Instead of a pattern the three parts can be given separately:\n"
           "  --prefix <text>    leading characters\n"
           "  --middle <text>    characters somewhere in the middle (centered unless --middle-at is given)\n"
           "  --middle-at <n>    position of the first middle character, 0 to 55\n"
           "  --suffix <text>    trailing characters, ending with ad, id, qd or yd\n"
           "\n"
           "Options:\n"
           "  --pattern <text>   address pattern (may also be given as the first argument)\n"
           "  --output <dir>     folder that receives one <address>.onion directory per match,\n"
           "                     default onion-keys (created readable by your user only)\n"
           "  --count <n>        number of matching addresses to find, default 1\n"
           "  --threads <n>      CPU threads for generating start keys, default all\n"
           "  --help             show this text\n"
           "\n"
           "Examples:\n"
           "  vanity-generator onion --prefix tor\n"
           "  vanity-generator onion \"hello*\" --output keys\n"
           "  vanity-generator onion --prefix my --suffix aad --count 3\n"
           "  vanity-generator onion --prefix abc --middle def --middle-at 20\n";
    print_gpu_usage(out);
}

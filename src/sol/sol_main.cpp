#include "sol_main.h"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <iostream>

#include "sol_host.h"
#include "sol_selftest.h"
#include "../common/base58.h"
#include "../common/console.h"
#include "../common/gpu_backend.h"
#include "../common/session.h"

namespace {

constexpr uint32_t kMaxBatch = 1u << 18;

void handle_signal(int)
{
    request_stop();
}

bool validate_output(const SolOptions& options, std::string& error)
{
    namespace fs = std::filesystem;
    std::vector<fs::path> paths;
    const auto& log = global_ui_options().log_path;
    for (const auto* name : {&options.output, &options.keypair, &log}) {
        if (name->empty()) {
            continue;
        }
        const fs::path file(std::u8string(name->begin(), name->end()));
        std::error_code ec;
        if (name == &options.keypair && fs::exists(file, ec)) {
            error = "the keypair file already exists. Choose an unused path";
            return false;
        }
        if (name != &log &&
            (ec || (!file.parent_path().empty() && !fs::is_directory(file.parent_path(), ec)) || fs::is_directory(file, ec))) {
            error = "invalid output path. Choose a file in an existing directory";
            return false;
        }
        const auto absolute = fs::absolute(file, ec);
        const auto path = fs::weakly_canonical(absolute, ec);
        if (ec || path.empty()) {
            error = "cannot resolve the output path";
            return false;
        }
        for (const auto& other : paths) {
            if (_wcsicmp(path.c_str(), other.c_str()) == 0 || fs::equivalent(path, other, ec)) {
                error = "--output, --keypair and --log require separate files";
                return false;
            }
        }
        paths.push_back(path);
    }
    return true;
}

bool emit_result(Session& session, const SolOptions& options, const SolPattern& pattern, uint32_t index,
                 const SolKey& key, std::string& error)
{
    const Ed25519Public pub = ed25519_derive_public(key.seed);
    const std::string address = base58::encode(pub);
    if (!sol_text_matches(pattern, address)) {
        error = "a Solana GPU result failed CPU verification";
        return false;
    }
    std::string info = "\n=== match " + std::to_string(index) + " ===\naddress     : " + address + "\n";
    if (!key.phrase.empty()) {
        info += "path        : m/44'/501'/0'/0'\n";
    }
    SecureString text;
    if (!options.output.empty() || !options.hide_secret) {
        text.reserve(info.size() + key.phrase.size() + 200);
        text += info;
        if (!key.phrase.empty()) {
            text += "mnemonic    : ";
            text += key.phrase;
            text += '\n';
        }
        text += "private key : ";
        text += sol_keypair_text(key.seed.data(), pub, false);
        text += '\n';
        if (options.passphrase_set) {
            text += "passphrase  : required, not stored in this file\n";
        }
        if (!options.output.empty() && !append_private_file(options.output, text, error)) {
            return false;
        }
    }
    if (!options.keypair.empty()) {
        const auto json = sol_keypair_text(key.seed.data(), pub, true);
        if (!create_private_file(options.keypair, json.data(), json.size(), error)) {
            if (!options.output.empty()) {
                error += ". The recovery phrase and private key were saved to " + options.output;
            }
            return false;
        }
    }
    if (options.hide_secret) {
        session.print(info);
    } else {
        session.print(text);
    }
    session.add_match(address);
    return true;
}

int run_search(const SolOptions& options, const SolPattern& pattern, GpuBackend& gpu, Session& session, const Bip39Params* params)
{
    const uint32_t capacity = std::clamp(gpu.info.key_lanes() * 4, 4096u, kMaxBatch);
    std::string error;
    if (!gpu.prepare_sol(capacity, ed25519_cached_base_table(), error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    const bool tested = params ? sol_mnemonic_self_test(gpu, error) : sol_self_test(gpu, error);
    if (!tested) {
        std::cerr << "error: Solana self-test failed: " << error << "\n";
        return 1;
    }
    const size_t stride = params ? params->entropy_len : 32;
    SecureBytes entropy(static_cast<size_t>(capacity) * stride);
    if (!secure_memory_locked()) {
        session.warn("warning: secret buffers could not be locked in RAM (see SECURITY.md)");
    }
    session.add_note("self-test passed (CPU and GPU known-answer tests)");
    if (!dashboard_available(global_ui_options())) {
        std::printf("self-test    : passed\n\n");
        std::fflush(stdout);
    }
    if (!session.start()) {
        std::cerr << "error: " << session.error() << "\n";
        return 1;
    }
    std::vector<uint8_t> matches;
    uint32_t batch = params ? (gpu.info.opencl ? 256u : 1024u) : std::min(capacity, gpu.info.key_lanes());
    uint32_t found = 0;
    bool failed = false;
    while (found < options.count && !failed && !stop_requested()) {
        session.wait_if_paused();
        if (stop_requested()) {
            break;
        }
        const uint32_t count = pattern.fixed_characters == 0 ? std::min(batch, options.count - found) : batch;
        const size_t bytes = static_cast<size_t>(count) * stride;
        secure_random(entropy.data(), bytes);
        const auto start = std::chrono::steady_clock::now();
        if (!gpu.run_sol(entropy.data(), count, pattern.target, matches, error, params)) {
            failed = true;
        } else {
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
            batch = static_cast<uint32_t>(std::clamp(batch * std::clamp(150.0 / std::max(ms, 1.0), 0.5, 2.0),
                                                     128.0, static_cast<double>(capacity)));
            session.add_work(count);
            for (uint32_t i = 0; i < count && found < options.count; ++i) {
                if (!matches[i]) {
                    continue;
                }
                session.wait_if_paused();
                if (stop_requested()) {
                    break;
                }
                const SolKey key(entropy.data() + i * stride, params);
                if (!emit_result(session, options, pattern, found + 1, key, error)) {
                    failed = true;
                    break;
                }
                ++found;
            }
        }
        secure_wipe(entropy.data(), bytes);
        secure_scrub_stack();
    }
    if (failed) {
        session.warn("error: " + error);
    }
    session.finish(failed);
    return !failed && (found > 0 || session.ended_by_duration()) ? 0 : 1;
}

}

int sol_main(std::vector<std::string>& args)
{
    SolOptions options;
    WipeGuard<SecureString> passphrase_guard(options.passphrase);
    std::string error;
    if (!parse_sol_options(args, options, error)) {
        std::cerr << "error: " << error << "\n\n";
        print_sol_usage(std::cerr);
        return 2;
    }
    if (options.help) {
        print_sol_usage(std::cout);
        print_ui_usage(std::cout);
        return 0;
    }
    SolPattern pattern;
    if (!parse_sol_pattern(options, pattern, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }
    if (!validate_output(options, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    const bool mnemonic = options.mode == SolMode::Mnemonic;
    std::vector<Bip39Params, SecureAllocator<Bip39Params>> params(mnemonic ? 1 : 0);
    if (mnemonic) {
        if (!bip39_words_ok(error)) {
            std::cerr << "error: " << error << "\n";
            return 1;
        }
        if (options.ask_passphrase && !ask_passphrase(options.passphrase, error)) {
            std::cerr << "error: " << error << "\n";
            return 2;
        }
        if (options.passphrase_set) {
            std::cerr << "warning: a command-line passphrase may be saved in shell history. Use --ask-passphrase instead.\n";
        }
        options.passphrase_set = !options.passphrase.empty();
        if (!bip39_make_params(options.words, options.passphrase.data(), options.passphrase.size(), params.front(), error)) {
            std::cerr << "error: " << error << "\n";
            return 2;
        }
        secure_clear(options.passphrase);
    }
    if (!secure_random_self_check()) {
        std::cerr << "error: the operating system random number generator failed its sanity check\n";
        return 1;
    }
    auto gpu = open_gpu(options.gpu, mnemonic ? GpuTask::SolMnemonic : GpuTask::SolKey, error);
    if (!gpu) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    SessionConfig config;
    config.command = "sol";
    config.mode = mnemonic ? "mnemonic, " + std::to_string(options.words) + " words, " +
                             (options.passphrase_set ? "with passphrase" : "no passphrase") : "Solana Ed25519 keypair";
    config.unit = "addresses";
    config.target = pattern.text;
    config.expected_work = pattern.expected_work;
    config.fixed_digits = pattern.fixed_characters;
    config.wanted = options.count;
    config.gpu = gpu->info;
    config.device_index = options.gpu.device;
    config.ui = global_ui_options();
    if (mnemonic) {
        config.notes.push_back("Solana derivation path m/44'/501'/0'/0'");
    }
    if (!options.output.empty()) {
        config.notes.push_back("saving results to " + options.output);
    }
    if (!options.keypair.empty()) {
        config.notes.push_back("saving keypair to " + options.keypair);
    }
    if (!dashboard_available(config.ui)) {
        std::printf("device       : %s\n", gpu->info.description().c_str());
        std::printf("mode         : %s\n", config.mode.c_str());
        std::printf("pattern      : %s%s\n", pattern.text.c_str(), options.ignore_case ? " (ignore case)" : "");
        std::printf("fixed chars  : %d (about %.3e addresses per match)\n", pattern.fixed_characters, pattern.expected_work);
        if (!options.output.empty()) {
            std::printf("output       : %s\n", options.output.c_str());
        }
        if (!options.keypair.empty()) {
            std::printf("keypair      : %s\n", options.keypair.c_str());
        }
        std::fflush(stdout);
    }
    Session session(config);
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
    return run_search(options, pattern, *gpu, session, mnemonic ? params.data() : nullptr);
}

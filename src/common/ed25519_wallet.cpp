#include "ed25519_wallet.h"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <future>
#include <iostream>
#include <thread>

#include "console.h"
#include "../gpg/ed25519.h"

namespace {

constexpr uint32_t kMaxBatch = 1u << 18;

void handle_signal(int)
{
    request_stop();
}

}

bool Ed25519Result::save(Session& session, const Ed25519Options& options, uint32_t index, std::string& error) const
{
    const std::string info = "\n=== match " + std::to_string(index) + " ===\naddress     : " + address + "\n" + details;
    SecureString text;
    if (!options.output.empty() || !options.hide_secret) {
        text.reserve(info.size() + phrase.size() + private_key.size() + 128);
        text += info;
        if (!phrase.empty()) {
            text += "mnemonic    : ";
            text += phrase;
            text += '\n';
        }
        text += "private key : ";
        text += private_key;
        text += '\n';
        if (options.passphrase_set) {
            text += "passphrase  : required, not stored in this file\n";
        }
        if (!options.output.empty() && !append_private_file(options.output, text, error)) {
            return false;
        }
    }
    if (!options.keypair.empty()) {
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

bool Ed25519Search::save_matches(Session& session, const uint8_t* entropy, const MnemonicParams* params,
                                  const std::vector<uint8_t>& matches, uint32_t count, uint32_t& found, std::string& error) const
{
    const size_t stride = params ? params->entropy_len : 32;
    const uint32_t group_size = params ? settings_.threads : std::min(256u, settings_.threads * 4);
    std::vector<uint32_t> indices;
    for (uint32_t i = 0; i < count && found < settings_.count && !stop_requested();) {
        indices.clear();
        while (i < count && indices.size() < group_size && indices.size() < settings_.count - found) {
            const auto hit = std::find(matches.data() + i, matches.data() + count, uint8_t{1});
            i = static_cast<uint32_t>(hit - matches.data());
            if (i < count) {
                indices.push_back(i++);
            }
        }
        if (indices.empty()) {
            break;
        }
        session.wait_if_paused();
        if (stop_requested()) {
            break;
        }
        const size_t workers = std::min<size_t>(indices.size(), settings_.threads);
        std::vector<Ed25519Result> results(indices.size());
        std::vector<std::string> problems(workers);
        const auto check = [&](size_t worker) {
            for (size_t j = worker; j < indices.size() && !stop_requested(); j += workers) {
                if (!verify(entropy + indices[j] * stride, params, results[j], problems[worker])) {
                    if (problems[worker].empty()) {
                        problems[worker] = "CPU verification failed";
                    }
                    break;
                }
            }
            secure_scrub_stack();
        };
        try {
            std::vector<std::jthread> pool;
            for (size_t worker = 1; worker < workers; ++worker) {
                pool.emplace_back(check, worker);
            }
            check(0);
        } catch (const std::system_error&) {
            error = "cannot start verification threads. Try a smaller --threads value";
            return false;
        }
        for (const auto& problem : problems) {
            if (!problem.empty()) {
                error = problem;
                return false;
            }
        }
        for (const auto& result : results) {
            session.wait_if_paused();
            if (stop_requested()) {
                break;
            }
            if (!result.save(session, settings_, found + 1, error)) {
                return false;
            }
            ++found;
        }
    }
    return true;
}

int Ed25519Search::search(GpuBackend& gpu, Session& session, const MnemonicParams* params) const
{
    const auto& options = settings_;
    const double expected = config.expected_work * options.count;
    const uint32_t max_batch = std::clamp(gpu.info.key_lanes() * 8, 4096u, kMaxBatch);
    const uint32_t capacity = inputs_per_address > 1 ? kMaxBatch
        : static_cast<uint32_t>(std::clamp(4.0 * expected, 4096.0, static_cast<double>(max_batch)));
    std::string error;
    if (!gpu.prepare_ed25519(capacity, ed25519_cached_base_table(), error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    if (!self_test(gpu, error)) {
        std::cerr << "error: " << config.command << " self-test failed: " << error << "\n";
        return 1;
    }
    const size_t stride = params ? params->entropy_len : 32;
    SecureBytes entropy(static_cast<size_t>(capacity) * stride);
    SecureBytes next(!params && config.fixed_digits && expected >= capacity ? entropy.size() : 0);
    std::future<void> filling;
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
    uint32_t batch = std::min(capacity, gpu.info.key_lanes());
    if (params) {
        batch = gpu.info.nvidia ? std::min(batch, 4096u) : 256u;
    }
    if (inputs_per_address > 1) {
        batch = capacity;
    }
    uint32_t found = 0;
    bool failed = false;
    while (found < options.count && !failed && !stop_requested()) {
        session.wait_if_paused();
        if (stop_requested()) {
            break;
        }
        uint32_t count = batch;
        if (inputs_per_address > 1) {
            const double wanted = 4.0 * config.expected_work * (options.count - found) * inputs_per_address;
            count = static_cast<uint32_t>(std::min<double>(batch, wanted));
        } else if (config.fixed_digits == 0) {
            count = std::min(batch, options.count - found);
        }
        const size_t bytes = static_cast<size_t>(count) * stride;
        if (filling.valid()) {
            filling.get();
            entropy.swap(next);
            if (bytes < entropy.size()) {
                secure_wipe(entropy.data() + bytes, entropy.size() - bytes);
            }
        } else {
            secure_random(entropy.data(), bytes);
        }
        if (!next.empty() && bytes == next.size()) {
            filling = std::async([data = next.data(), bytes] {
                secure_random(data, bytes);
                secure_scrub_stack();
            });
        }
        const auto start = std::chrono::steady_clock::now();
        if (!match(gpu, session, entropy.data(), count, params, matches, error)) {
            failed = true;
        } else {
            if (inputs_per_address == 1) {
                const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
                const double scaled = batch * std::clamp(150.0 / std::max(ms, 1.0), 0.5, 2.0);
                batch = params ? gpu.info.mnemonic_batch(scaled, capacity)
                               : static_cast<uint32_t>(std::clamp(scaled, 128.0, static_cast<double>(capacity)));
            }
            session.add_work(count);
            failed = !save_matches(session, entropy.data(), params, matches, count, found, error);
        }
        secure_wipe(entropy.data(), bytes);
        secure_scrub_stack();
    }
    if (filling.valid()) {
        filling.wait();
        secure_wipe(next.data(), next.size());
    }
    if (failed) {
        session.warn("error: " + error);
    }
    session.finish(failed);
    return !failed && (found > 0 || session.ended_by_duration()) ? 0 : 1;
}

int Ed25519Search::run()
{
    auto& options = settings_;
    std::string error;
    if (!options.validate_output(error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    const bool mnemonic = options.mode == Ed25519Mode::Mnemonic;
    std::vector<MnemonicParams, SecureAllocator<MnemonicParams>> params(mnemonic ? 1 : 0);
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
        if (!make_params(params.front(), error)) {
            std::cerr << "error: " << error << "\n";
            return 2;
        }
        secure_clear(options.passphrase);
    }
    if (!secure_random_self_check()) {
        std::cerr << "error: the operating system random number generator failed its sanity check\n";
        return 1;
    }
    auto gpu = open_gpu(options.gpu, task_, error);
    if (!gpu) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    if (mnemonic) {
        config.mode += ", " + std::to_string(options.words) + " words, " +
                       (options.passphrase_set ? "with passphrase" : "no passphrase");
    }
    config.unit = "addresses";
    config.wanted = options.count;
    config.gpu = gpu->info;
    config.device_index = options.gpu.device;
    config.ui = global_ui_options();
    if (!options.output.empty()) {
        config.notes.push_back("saving results to " + options.output);
    }
    if (!options.keypair.empty()) {
        config.notes.push_back("saving keypair to " + options.keypair);
    }
    if (!dashboard_available(config.ui)) {
        std::printf("device       : %s\n", gpu->info.description().c_str());
        std::printf("mode         : %s\n", config.mode.c_str());
        std::printf("pattern      : %s%s\n", config.target.c_str(), options.ignore_case ? " (ignore case)" : "");
        std::printf("fixed chars  : %d (about %.3e addresses per match)\n", config.fixed_digits, config.expected_work);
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
    return search(*gpu, session, mnemonic ? params.data() : nullptr);
}

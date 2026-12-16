#include "tron_main.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "../common/console.h"
#include "../common/format.h"
#include "../common/gpu_pci.h"
#include "../common/secure.h"
#include "../common/session.h"
#include "../common/ui_options.h"
#include "../eth/eth_selftest.h"
#include "../eth/gpu_eth.h"
#include "tron_cli.h"
#include "tron_host.h"
#include "tron_selftest.h"

namespace {

constexpr double kTargetLaunchMs = 250.0;
constexpr uint32_t kMaxMnemonicBatch = 1u << 18;
constexpr const char* kDerivationPath = "m/44'/195'/0'/0/0";

struct ParamsWiper {
    EthMnemonicParams& params;
    ~ParamsWiper()
    {
        secure_wipe(&params, sizeof(params));
    }
};

void handle_signal(int)
{
    request_stop();
}

void parallel_for(size_t count, unsigned threads, const std::function<void(size_t)>& work)
{
    if (count == 0) {
        return;
    }
    const unsigned workers = static_cast<unsigned>(std::min<size_t>(std::max(1u, threads), count));
    if (workers == 1) {
        for (size_t i = 0; i < count; ++i) {
            work(i);
        }
        return;
    }
    std::atomic<size_t> next{0};
    std::vector<std::thread> pool;
    for (unsigned w = 0; w < workers; ++w) {
        pool.emplace_back([&] {
            for (;;) {
                const size_t i = next.fetch_add(1);
                if (i >= count) {
                    return;
                }
                work(i);
            }
        });
    }
    for (std::thread& worker : pool) {
        worker.join();
    }
}

double adapt_scale(double elapsed_ms)
{
    return std::clamp(kTargetLaunchMs / std::max(elapsed_ms, 1.0), 0.5, 2.0);
}

bool classic_output()
{
    return !dashboard_available(global_ui_options());
}

void announce_self_test(Session& session)
{
    if (classic_output()) {
        std::printf("self-test    : passed\n\n");
        std::fflush(stdout);
    }
    session.add_note("self-test passed (CPU and GPU known-answer tests)");
}

void report_secret_memory(Session& session)
{
    if (secure_memory_locked()) {
        session.add_note("secret buffers are locked in RAM and wiped after use");
    } else {
        session.add_note("secret buffers are wiped after use but could not be locked in RAM");
        session.warn("warning: secret memory could not be locked in RAM, so the operating system may write it to disk (see SECURITY.md)");
    }
}

std::string matching_address(const TronPattern& pattern, const EthAddress& address)
{
    std::string text = tron_address_text(address);
    return tron_text_matches(pattern, text) ? text : std::string();
}

bool emit_result(Session& session, const TronOptions& options, bool passphrase_used, uint32_t index, const std::string& address,
                 const uint8_t key[32], const SecureString* phrase)
{
    std::string mode_line;
    if (phrase != nullptr) {
        mode_line = "mnemonic, " + std::to_string(options.words) + " words, " + (passphrase_used ? "with passphrase" : "no passphrase");
    } else {
        mode_line = "private key";
    }
    SecureString secrets;
    secrets.reserve((phrase != nullptr ? phrase->size() : 0) + 256);
    if (phrase != nullptr) {
        secrets += "mnemonic    : ";
        secrets += *phrase;
        secrets += '\n';
    }
    secrets += "private key : ";
    secrets += to_hex_secret(key, 32, true);
    secrets += '\n';
    std::string info = "address     : " + address + "\nmode        : " + mode_line + "\n";
    if (phrase != nullptr) {
        info += std::string("path        : ") + kDerivationPath + "\n";
    }

    SecureString text;
    text.reserve(info.size() + secrets.size() + 256);
    text += "\n=== match ";
    text += std::to_string(index);
    text += " ===\n";
    text += info;
    bool saved = false;
    if (!options.output.empty()) {
        SecureString file_text;
        file_text.reserve(info.size() + secrets.size() + 128);
        file_text += info;
        file_text += secrets;
        if (passphrase_used) {
            file_text += "passphrase  : required, not stored in this file\n";
        }
        file_text += '\n';
        std::string error;
        saved = append_private_file(options.output, file_text, error);
        if (saved) {
            text += "saved to    : ";
            text += options.output;
            text += '\n';
        } else {
            session.warn("error: " + error + "; the secrets are printed below instead");
        }
    }
    if (!saved || !options.hide_secret) {
        text += secrets;
        if (passphrase_used) {
            text += "passphrase  : the one you entered (not shown)\n";
        }
    }
    session.print(text);
    session.add_match(address);
    secure_clear(text);
    secure_clear(secrets);
    secure_scrub_stack();
    return saved || options.output.empty();
}

void seed_thread(uint8_t* key, uint32_t* point)
{
    for (;;) {
        eth_random_key(key);
        if (eth_public_point(key, point)) {
            return;
        }
    }
}

int run_key_mode(const TronOptions& options, const TronPattern& pattern, const GpuInfo& gpu_info, Session& session)
{
    std::string error;
    const uint32_t thread_count = std::max<uint32_t>(1024u, static_cast<uint32_t>(gpu_info.multiprocessors) * 512u);
    if (!gpu_eth_key_prepare(thread_count, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    if (!tron_gpu_key_self_test(error)) {
        std::cerr << "error: GPU self-test failed: " << error << "\n";
        return 1;
    }
    announce_self_test(session);

    unsigned cpu_threads = options.threads;
    if (cpu_threads == 0) {
        cpu_threads = std::max(1u, std::thread::hardware_concurrency());
    }
    SecureBytes scalars(static_cast<size_t>(thread_count) * 32);
    std::vector<uint32_t> points(static_cast<size_t>(thread_count) * 16);
    std::vector<uint64_t> seeded_at(thread_count, 0);
    report_secret_memory(session);
    std::fprintf(stderr, "generating %u independent random start keys ...\n", thread_count);
    parallel_for(thread_count, cpu_threads, [&](size_t t) { seed_thread(&scalars[t * 32], &points[t * 16]); });
    if (!gpu_eth_key_load(0, thread_count, points.data(), error)) {
        std::cerr << "error: " << error << "\n";
        secure_wipe(scalars.data(), scalars.size());
        return 1;
    }

    session.start();
    uint64_t global_steps = 0;
    uint32_t batches = 4;
    uint32_t found = 0;
    bool failed = false;
    std::vector<uint32_t> steps_result;

    while (!stop_requested() && found < options.count && !failed) {
        session.wait_if_paused();
        if (stop_requested()) {
            break;
        }
        const uint32_t steps = batches * static_cast<uint32_t>(kEthBatch);
        const auto launch_start = std::chrono::steady_clock::now();
        if (!gpu_tron_key_run(thread_count, batches, pattern.target, steps_result, error)) {
            session.warn("error: " + error);
            failed = true;
            break;
        }
        const double elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - launch_start).count();
        session.add_work(static_cast<double>(thread_count) * steps);

        std::vector<uint32_t> hit_threads;
        for (uint32_t t = 0; t < thread_count; ++t) {
            if (steps_result[t] != 0) {
                hit_threads.push_back(t);
            }
        }
        for (uint32_t t : hit_threads) {
            if (found >= options.count) {
                break;
            }
            uint8_t key[32];
            std::memcpy(key, &scalars[static_cast<size_t>(t) * 32], 32);
            eth_key_add(key, (global_steps - seeded_at[t]) + steps_result[t]);
            EthAddress address;
            const std::string found_address = eth_address_from_key(key, address) ? matching_address(pattern, address) : std::string();
            if (!found_address.empty()) {
                ++found;
                emit_result(session, options, false, found, found_address, key, nullptr);
            } else {
                session.warn("warning: discarded a GPU result that failed CPU verification");
            }
            secure_wipe(key, sizeof(key));
        }
        global_steps += steps;
        if (found >= options.count || stop_requested()) {
            break;
        }
        if (!hit_threads.empty()) {
            parallel_for(hit_threads.size(), cpu_threads, [&](size_t n) {
                const uint32_t t = hit_threads[n];
                seed_thread(&scalars[static_cast<size_t>(t) * 32], &points[static_cast<size_t>(t) * 16]);
                seeded_at[t] = global_steps;
            });
            size_t n = 0;
            while (n < hit_threads.size() && !failed) {
                size_t run = 1;
                while (n + run < hit_threads.size() && hit_threads[n + run] == hit_threads[n] + run) {
                    ++run;
                }
                if (!gpu_eth_key_load(hit_threads[n], static_cast<uint32_t>(run), &points[static_cast<size_t>(hit_threads[n]) * 16], error)) {
                    session.warn("error: " + error);
                    failed = true;
                }
                n += run;
            }
        }
        const double scaled = static_cast<double>(batches) * adapt_scale(elapsed_ms);
        batches = static_cast<uint32_t>(std::clamp(scaled + 0.5, 1.0, 65536.0));
    }

    session.finish(failed);
    secure_wipe(scalars.data(), scalars.size());
    secure_scrub_stack();
    return ((found > 0 || session.ended_by_duration()) && !failed) ? 0 : 1;
}

int run_mnemonic_mode(const TronOptions& options, const TronPattern& pattern, const SecureString& passphrase, Session& session)
{
    std::string error;
    EthMnemonicParams params;
    ParamsWiper params_wiper{params};
    if (!eth_make_mnemonic_params(options.words, passphrase, EthTarget{}, params, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }
    if (!gpu_eth_mnemonic_prepare(kMaxMnemonicBatch, params.entropy_len, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    if (!tron_gpu_mnemonic_self_test(error)) {
        std::cerr << "error: GPU self-test failed: " << error << "\n";
        return 1;
    }
    announce_self_test(session);

    const bool passphrase_used = !passphrase.empty();
    SecureBytes entropy(static_cast<size_t>(kMaxMnemonicBatch) * params.entropy_len);
    uint32_t count = 1024;
    uint32_t found = 0;
    bool failed = false;
    std::vector<uint32_t> hits;

    report_secret_memory(session);
    session.start();
    while (!stop_requested() && found < options.count && !failed) {
        session.wait_if_paused();
        if (stop_requested()) {
            break;
        }
        secure_random(entropy.data(), static_cast<size_t>(count) * params.entropy_len);
        uint32_t total_hits = 0;
        const auto launch_start = std::chrono::steady_clock::now();
        if (!gpu_tron_mnemonic_run(entropy.data(), count, params, pattern.target, hits, total_hits, error)) {
            session.warn("error: " + error);
            failed = true;
            break;
        }
        const double elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - launch_start).count();
        session.add_work(static_cast<double>(count));
        for (uint32_t index : hits) {
            if (found >= options.count) {
                break;
            }
            if (index >= count) {
                continue;
            }
            SecureString phrase;
            uint8_t key[32];
            EthAddress address;
            const bool derived = tron_mnemonic_derive(&entropy[static_cast<size_t>(index) * params.entropy_len], params, phrase, key, address);
            const std::string found_address = derived ? matching_address(pattern, address) : std::string();
            if (!found_address.empty()) {
                ++found;
                emit_result(session, options, passphrase_used, found, found_address, key, &phrase);
            } else {
                session.warn("warning: discarded a GPU result that failed CPU verification");
            }
            secure_wipe(key, sizeof(key));
            secure_clear(phrase);
        }
        secure_wipe(entropy.data(), static_cast<size_t>(count) * params.entropy_len);
        const double scaled = static_cast<double>(count) * adapt_scale(elapsed_ms);
        count = static_cast<uint32_t>(std::clamp(scaled, 256.0, static_cast<double>(kMaxMnemonicBatch)));
    }

    session.finish(failed);
    secure_wipe(entropy.data(), entropy.size());
    secure_scrub_stack();
    return ((found > 0 || session.ended_by_duration()) && !failed) ? 0 : 1;
}

bool ask_passphrase(SecureString& passphrase, std::string& error)
{
    SecureString again;
    WipeGuard<SecureString> guard(again);
    if (!read_secret_line("Passphrase (empty for none): ", passphrase, error)) {
        return false;
    }
    if (!read_secret_line("Repeat passphrase: ", again, error)) {
        return false;
    }
    if (passphrase != again) {
        error = "the passphrases do not match";
        return false;
    }
    return true;
}

}

int tron_main(std::vector<std::string>& args)
{
    TronOptions options;
    WipeGuard<SecureString> passphrase_guard(options.passphrase);
    std::string error;
    const bool parsed = parse_tron_options(args, options, error);
    for (std::string& item : args) {
        secure_clear(item);
    }
    if (!parsed) {
        std::cerr << "error: " << error << "\n\n";
        print_tron_usage(std::cerr);
        return 2;
    }
    if (options.help) {
        print_tron_usage(std::cout);
        print_ui_usage(std::cout);
        return 0;
    }

    TronPattern pattern;
    if (!parse_tron_pattern(options.pattern, options.ignore_case, pattern, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }

    SecureString& passphrase = options.passphrase;
    if (options.mode == TronMode::Mnemonic) {
        if (options.ask_passphrase) {
            if (!ask_passphrase(passphrase, error)) {
                std::cerr << "error: " << error << "\n";
                return 2;
            }
        } else if (options.passphrase_set) {
            std::cerr << "warning: a passphrase given on the command line may be stored in your shell history; "
                         "--ask-passphrase avoids that\n";
        }
        EthMnemonicParams probe;
        const bool probe_ok = eth_make_mnemonic_params(options.words, passphrase, EthTarget{}, probe, error);
        secure_wipe(&probe, sizeof(probe));
        if (!probe_ok) {
            std::cerr << "error: " << error << "\n";
            return 2;
        }
    }

    if (!secure_random_self_check()) {
        std::cerr << "error: the operating system random number generator failed its sanity check\n";
        return 1;
    }
    if (!bip39_words_ok(error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    if (!eth_cpu_self_test(error) || !tron_cpu_self_test(error)) {
        std::cerr << "error: CPU self-test failed: " << error << "\n";
        return 1;
    }

    GpuInfo gpu_info;
    if (!gpu_eth_init(options.device, gpu_info, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    gpu_pci_bus_id(options.device, gpu_info.pci_bus_id);

    if (classic_output()) {
        std::printf("device       : %s (sm_%d%d, %d multiprocessors)\n", gpu_info.name.c_str(), gpu_info.major, gpu_info.minor,
                    gpu_info.multiprocessors);
        if (options.mode == TronMode::Key) {
            std::printf("mode         : private key\n");
        } else {
            std::printf("mode         : mnemonic, %u words, %s\n", options.words, passphrase.empty() ? "no passphrase" : "with passphrase");
            std::printf("path         : %s\n", kDerivationPath);
        }
        std::printf("pattern      : %s\n", pattern.text.c_str());
        std::printf("case         : %s\n", options.ignore_case ? "ignored" : "exact (add --ignore-case to accept upper and lower case)");
        std::printf("fixed chars  : %d (about %.3e addresses per match)\n", pattern.fixed_characters, pattern.expected_work);
        std::fflush(stdout);
    }

    SessionConfig config;
    config.command = "tron";
    if (options.mode == TronMode::Key) {
        config.mode = "private key";
        config.unit = "addresses";
    } else {
        config.mode = "mnemonic, " + std::to_string(options.words) + " words" + (passphrase.empty() ? "" : ", passphrase");
        config.unit = "mnemonics";
        config.notes.push_back(std::string("derivation path ") + kDerivationPath);
    }
    config.target = pattern.text;
    config.expected_work = pattern.expected_work;
    config.fixed_digits = pattern.fixed_characters;
    config.wanted = options.count;
    config.gpu = gpu_info;
    config.device_index = options.device;
    config.ui = global_ui_options();
    config.notes.push_back(options.ignore_case ? "case is ignored: upper and lower case letters are both accepted"
                                               : "case must match exactly; add --ignore-case to accept both cases");
    Session session(config);

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    const int result = options.mode == TronMode::Key ? run_key_mode(options, pattern, gpu_info, session)
                                                     : run_mnemonic_mode(options, pattern, passphrase, session);
    gpu_eth_shutdown(!options.no_gpu_sweep);
    return result;
}

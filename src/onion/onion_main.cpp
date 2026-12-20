#include "onion_main.h"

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

#include "../common/gpu_pci.h"
#include "../common/secure.h"
#include "../common/session.h"
#include "../common/ui_options.h"
#include "gpu_onion.h"
#include "onion_cli.h"
#include "onion_host.h"
#include "onion_selftest.h"

namespace {

constexpr double kTargetLaunchMs = 250.0;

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

bool emit_result(Session& session, const OnionOptions& options, uint32_t index, const std::string& address, const uint8_t scalar[32],
                 const Ed25519Public& pub)
{
    SecureBytes prefix(32);
    secure_random(prefix.data(), prefix.size());
    SecureBytes secret_file = onion_secret_key_file(scalar, prefix.data());
    std::string directory;
    std::string error;
    const bool saved = onion_save_key(options.output, address, secret_file, pub, directory, error);

    SecureString text;
    text.reserve(512);
    text += "\n=== match ";
    text += std::to_string(index);
    text += " ===\naddress     : ";
    text += address;
    text += ".onion\n";
    if (saved) {
        text += "saved to    : ";
        text += directory;
        text += '\n';
    } else {
        session.warn("error: " + error + "; the key is printed below instead");
        text += "key file    : hs_ed25519_secret_key (base64, decode it into a file with that name)\n";
        text += onion_base64(secret_file);
        text += '\n';
    }
    session.print(text);
    session.add_match(address + ".onion");
    secure_clear(text);
    secure_wipe(prefix.data(), prefix.size());
    secure_wipe(secret_file.data(), secret_file.size());
    secure_scrub_stack();
    return saved;
}

void seed_lane(uint8_t* scalar, uint32_t* point)
{
    do {
        onion_random_scalar(scalar);
    } while (!onion_start_point(scalar, point));
}

int run_search(const OnionOptions& options, const OnionPattern& pattern, const GpuInfo& gpu_info, Session& session)
{
    std::string error;
    const uint32_t thread_count = std::max<uint32_t>(1024u, static_cast<uint32_t>(gpu_info.multiprocessors) * 512u);
    if (!gpu_onion_prepare(thread_count, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    if (!onion_gpu_self_test(error)) {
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
    parallel_for(thread_count, cpu_threads, [&](size_t t) { seed_lane(&scalars[t * 32], &points[t * 16]); });
    if (!gpu_onion_load(0, thread_count, points.data(), error)) {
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
        const uint32_t steps = batches * static_cast<uint32_t>(kOnionBatch);
        const auto launch_start = std::chrono::steady_clock::now();
        if (!gpu_onion_run(thread_count, batches, pattern.target, steps_result, error)) {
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
            uint8_t scalar[32];
            std::memcpy(scalar, &scalars[static_cast<size_t>(t) * 32], 32);
            onion_scalar_add(scalar, (global_steps - seeded_at[t]) + steps_result[t]);
            Ed25519Public pub;
            std::string address;
            if (onion_public_from_scalar(scalar, pub)) {
                address = onion_address_text(pub);
                if (!onion_text_matches(pattern, address)) {
                    address.clear();
                }
            }
            if (!address.empty()) {
                ++found;
                emit_result(session, options, found, address, scalar, pub);
            } else {
                session.warn("warning: discarded a GPU result that failed CPU verification");
            }
            secure_wipe(scalar, sizeof(scalar));
        }
        global_steps += steps;
        if (found >= options.count || stop_requested()) {
            break;
        }
        if (!hit_threads.empty()) {
            parallel_for(hit_threads.size(), cpu_threads, [&](size_t n) {
                const uint32_t t = hit_threads[n];
                seed_lane(&scalars[static_cast<size_t>(t) * 32], &points[static_cast<size_t>(t) * 16]);
                seeded_at[t] = global_steps;
            });
            size_t n = 0;
            while (n < hit_threads.size() && !failed) {
                size_t run = 1;
                while (n + run < hit_threads.size() && hit_threads[n + run] == hit_threads[n] + run) {
                    ++run;
                }
                if (!gpu_onion_load(hit_threads[n], static_cast<uint32_t>(run), &points[static_cast<size_t>(hit_threads[n]) * 16], error)) {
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

}

int onion_main(std::vector<std::string>& args)
{
    OnionOptions options;
    std::string error;
    if (!parse_onion_options(args, options, error)) {
        std::cerr << "error: " << error << "\n\n";
        print_onion_usage(std::cerr);
        return 2;
    }
    if (options.help) {
        print_onion_usage(std::cout);
        print_ui_usage(std::cout);
        return 0;
    }

    OnionPattern pattern;
    if (!parse_onion_pattern(options.pattern, pattern, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }

    if (!secure_random_self_check()) {
        std::cerr << "error: the operating system random number generator failed its sanity check\n";
        return 1;
    }
    if (!onion_cpu_self_test(error)) {
        std::cerr << "error: CPU self-test failed: " << error << "\n";
        return 1;
    }
    if (!onion_prepare_output(options.output, error)) {
        std::cerr << "error: " << error << " (" << options.output << ")\n";
        return 1;
    }

    GpuInfo gpu_info;
    if (!gpu_onion_init(options.device, gpu_info, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    gpu_pci_bus_id(options.device, gpu_info.pci_bus_id);

    if (classic_output()) {
        std::printf("device       : %s (sm_%d%d, %d multiprocessors)\n", gpu_info.name.c_str(), gpu_info.major, gpu_info.minor,
                    gpu_info.multiprocessors);
        std::printf("mode         : Tor v3 onion service key\n");
        std::printf("pattern      : %s.onion\n", pattern.text.c_str());
        std::printf("fixed chars  : %d (about %.3e addresses per match)\n", pattern.fixed_characters, pattern.expected_work);
        std::printf("output       : %s\n", options.output.c_str());
        std::fflush(stdout);
    }

    SessionConfig config;
    config.command = "onion";
    config.mode = "Tor v3 onion key";
    config.unit = "addresses";
    config.target = pattern.text + ".onion";
    config.expected_work = pattern.expected_work;
    config.fixed_digits = pattern.fixed_characters;
    config.wanted = options.count;
    config.gpu = gpu_info;
    config.device_index = options.device;
    config.ui = global_ui_options();
    config.notes.push_back("keys are saved as Tor HiddenServiceDir folders in " + options.output);
    Session session(config);

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    const int result = run_search(options, pattern, gpu_info, session);
    gpu_onion_shutdown();
    return result;
}

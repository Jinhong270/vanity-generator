#include "gpg_main.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <ctime>
#include <deque>
#include <functional>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "../common/format.h"
#include "../common/gpu_backend.h"
#include "../common/pattern.h"
#include "../common/secure.h"
#include "../common/session.h"
#include "../common/sha1_search.h"
#include "../common/ui_options.h"
#include "ed25519.h"
#include "gpg_cli.h"
#include "gpu.h"
#include "openpgp.h"

namespace {

constexpr uint64_t kCudaLaunchWork = 1ull << 31;
constexpr uint64_t kOpenClLaunchWork = 1ull << 24;
constexpr size_t kQueueCapacity = 3;

void handle_signal(int)
{
    request_stop();
}

struct Batch {
    std::vector<Ed25519Seed, SecureAllocator<Ed25519Seed>> seeds;
    std::vector<Ed25519Public> publics;
    std::vector<uint32_t> words;
};

void wipe_batch(Batch& batch)
{
    if (!batch.seeds.empty()) {
        secure_wipe(batch.seeds.data(), batch.seeds.size() * sizeof(Ed25519Seed));
    }
}

class BatchQueue {
public:
    explicit BatchQueue(size_t capacity) : capacity_(capacity) {}

    bool push(Batch& batch)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        not_full_.wait(lock, [this] { return closed_ || items_.size() < capacity_; });
        if (closed_) {
            return false;
        }
        items_.push_back(std::move(batch));
        lock.unlock();
        not_empty_.notify_one();
        return true;
    }

    bool pop(Batch& batch)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [this] { return closed_ || !items_.empty(); });
        if (closed_) {
            return false;
        }
        batch = std::move(items_.front());
        items_.pop_front();
        lock.unlock();
        not_full_.notify_one();
        return true;
    }

    void close()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            for (Batch& item : items_) {
                wipe_batch(item);
            }
            items_.clear();
        }
        not_full_.notify_all();
        not_empty_.notify_all();
    }

private:
    size_t capacity_;
    bool closed_ = false;
    std::deque<Batch> items_;
    std::mutex mutex_;
    std::condition_variable not_full_;
    std::condition_variable not_empty_;
};

void generate_key(Ed25519Seed& seed, Ed25519Public& pub)
{
    do {
        secure_random(seed.data(), seed.size());
    } while (seed[0] == 0);
    pub = ed25519_derive_public(seed);
}

void worker_main(BatchQueue& queue, uint32_t keys_per_batch)
{
    for (;;) {
        Batch batch;
        batch.seeds.resize(keys_per_batch);
        batch.publics.resize(keys_per_batch);
        batch.words.resize(static_cast<size_t>(keys_per_batch) * kKeyWordCount);
        for (uint32_t i = 0; i < keys_per_batch; ++i) {
            generate_key(batch.seeds[i], batch.publics[i]);
            sha1_key_words(batch.publics[i].data(), &batch.words[static_cast<size_t>(i) * kKeyWordCount]);
        }
        if (!queue.push(batch)) {
            wipe_batch(batch);
            return;
        }
    }
}

bool run_gpu_self_test(GpuBackend& gpu, uint32_t first_timestamp, uint64_t window, std::string& error)
{
    Ed25519Seed seed;
    Ed25519Public pub;
    generate_key(seed, pub);
    secure_wipe(seed.data(), seed.size());

    const uint64_t span = std::min<uint64_t>(window, gpu.info.opencl ? kOpenClLaunchWork : 1ull << 28);
    uint8_t random_bytes[8];
    secure_random(random_bytes, sizeof(random_bytes));
    uint64_t random_value = 0;
    for (uint8_t b : random_bytes) {
        random_value = (random_value << 8) | b;
    }
    const uint32_t timestamp = first_timestamp + static_cast<uint32_t>(random_value % span);

    const Sha1Digest fingerprint = openpgp_fingerprint(pub, timestamp);
    Pattern exact;
    if (!parse_pattern(to_hex(fingerprint.data(), fingerprint.size()), exact, error)) {
        return false;
    }
    std::vector<uint32_t> words(kKeyWordCount);
    sha1_key_words(pub.data(), words.data());

    std::vector<GpuHit> hits;
    uint32_t total_hits = 0;
    if (!gpu.run_gpg(words, 1, first_timestamp, span, exact.target, hits, total_hits, error)) {
        return false;
    }
    for (const GpuHit& hit : hits) {
        if (hit.key == 0 && hit.timestamp == timestamp) {
            return true;
        }
    }
    error = "the GPU search kernel did not find a known fingerprint";
    return false;
}

bool emit_result(Session& session, const Options& options, uint32_t index, const Ed25519Seed& seed, const Ed25519Public& pub,
                 uint32_t created, const Sha1Digest& fingerprint)
{
    SecureString armored = openpgp_armored_secret_key(seed, pub, created, options.user_id);
    const std::string fingerprint_hex = to_hex(fingerprint.data(), fingerprint.size());

    SecureString text;
    text.reserve(armored.size() + 512);
    text += "\n=== match ";
    text += std::to_string(index);
    text += " ===\nfingerprint : ";
    text += fingerprint_hex;
    text += "\nkey id      : ";
    text += fingerprint_hex.substr(24);
    text += "\ncreated     : ";
    text += format_time(created);
    text += " (unix ";
    text += std::to_string(created);
    text += ")\n";

    if (!options.output.empty()) {
        std::string error;
        if (!append_private_file(options.output, armored, error)) {
            session.warn("error: " + error);
            secure_clear(armored);
            secure_scrub_stack();
            return false;
        }
        text += "saved to    : ";
        text += options.output;
        text += '\n';
    }
    if (!options.hide_secret) {
        const SecureString seed_hex = to_hex_secret(seed.data(), seed.size(), false);
        text += "private key : ";
        text += seed_hex;
        text += "\n\n";
        text += armored;
    }
    session.print(text);
    session.add_match(fingerprint_hex);
    secure_clear(text);
    secure_clear(armored);
    secure_scrub_stack();
    return true;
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

}

int gpg_main(const std::vector<std::string>& args)
{
    Options options;
    std::string error;
    if (!parse_options(args, options, error)) {
        std::cerr << "error: " << error << "\n\n";
        print_gpg_usage(std::cerr);
        return 2;
    }
    if (options.help) {
        print_gpg_usage(std::cout);
        print_ui_usage(std::cout);
        return 0;
    }

    Pattern pattern;
    if (!parse_pattern(options.pattern, pattern, error)) {
        std::cerr << "error: " << error << "\n";
        return 2;
    }

    if (!secure_random_self_check()) {
        std::cerr << "error: the operating system random number generator failed its sanity check\n";
        return 1;
    }

    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    if (options.to_time > now) {
        std::cerr << "warning: --to is in the future; GnuPG rejects keys created in the future until that time\n";
    }
    const uint64_t window = static_cast<uint64_t>(options.to_time) - options.from_time + 1;

    auto backend = open_gpu(options.gpu, GpuTask::Gpg, error);
    if (!backend) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    GpuBackend& gpu = *backend;

    ed25519_warm_up();

    const double expected_attempts = std::ldexp(1.0, 4 * pattern.fixed_digits);
    const bool classic = !dashboard_available(global_ui_options());
    if (classic) {
        std::printf("device       : %s\n", gpu.info.description().c_str());
        std::printf("pattern      : %s\n", pattern.display.c_str());
        std::printf("fixed digits : %d (about %.3e fingerprints per match)\n", pattern.fixed_digits, expected_attempts);
        std::printf("time window  : %s .. %s (%llu creation times per key)\n", format_time(options.from_time).c_str(),
                    format_time(options.to_time).c_str(), static_cast<unsigned long long>(window));
        std::printf("user id      : %s\n", options.user_id.c_str());
        std::fflush(stdout);
    }

    if (!run_gpu_self_test(gpu, options.from_time, window, error)) {
        std::cerr << "error: GPU self-test failed: " << error << "\n";
        return 1;
    }
    if (classic) {
        std::printf("self-test    : passed\n\n");
        std::fflush(stdout);
    }

    SessionConfig config;
    config.command = "gpg";
    config.mode = "OpenPGP Ed25519 key";
    config.target = pattern.display;
    config.unit = "fingerprints";
    config.expected_work = expected_attempts;
    config.fixed_digits = pattern.fixed_digits;
    config.wanted = options.count;
    config.gpu = gpu.info;
    config.device_index = options.gpu.device;
    config.ui = global_ui_options();
    config.notes.push_back("self-test passed (GPU found a known fingerprint)");
    config.notes.push_back("creation times " + format_time(options.from_time) + " .. " + format_time(options.to_time));
    config.notes.push_back("user id " + options.user_id);
    Session session(config);

    const uint64_t limit = !gpu.info.opencl ? kCudaLaunchWork : gpu.info.nvidia ? 1ull << 28 : kOpenClLaunchWork;
    const double wanted = 4.0 * expected_attempts * options.count;
    const uint64_t launch_work = static_cast<uint64_t>(std::min(wanted, static_cast<double>(limit)));
    const uint32_t keys_per_launch = static_cast<uint32_t>(std::clamp<uint64_t>(launch_work / window, 1, kGpuMaxKeys));
    const uint64_t chunk = std::min<uint64_t>(window, std::max<uint64_t>(1, launch_work / keys_per_launch));

    unsigned thread_count = options.threads;
    if (thread_count == 0) {
        thread_count = std::max(1u, std::thread::hardware_concurrency());
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    BatchQueue queue(kQueueCapacity);
    std::vector<std::thread> workers;
    for (unsigned i = 0; i < thread_count; ++i) {
        workers.emplace_back(worker_main, std::ref(queue), keys_per_launch);
    }

    session.start();
    uint64_t keys_done = 0;
    uint32_t found = 0;
    bool failed = false;
    bool memory_reported = false;
    std::vector<GpuHit> hits;

    while (!stop_requested() && found < options.count && !failed) {
        Batch batch;
        if (!queue.pop(batch)) {
            break;
        }
        if (!memory_reported) {
            memory_reported = true;
            report_secret_memory(session);
        }
        std::vector<bool> exported(keys_per_launch, false);
        uint32_t remaining = keys_per_launch;
        for (uint64_t offset = 0; offset < window && remaining && !stop_requested() && found < options.count && !failed; offset += chunk) {
            session.wait_if_paused();
            if (stop_requested()) {
                break;
            }
            const uint64_t span = std::min<uint64_t>(chunk, window - offset);
            const uint32_t first = options.from_time + static_cast<uint32_t>(offset);
            uint32_t total_hits = 0;
            if (!gpu.run_gpg(batch.words, keys_per_launch, first, span, pattern.target, hits, total_hits, error)) {
                session.warn("error: " + error);
                failed = true;
                break;
            }
            session.add_work(static_cast<double>(span) * static_cast<double>(keys_per_launch));
            for (const GpuHit& hit : hits) {
                if (found >= options.count) {
                    break;
                }
                if (hit.key >= keys_per_launch || hit.timestamp < first || hit.timestamp - first >= span || exported[hit.key]) {
                    continue;
                }
                const Ed25519Public& pub = batch.publics[hit.key];
                const Sha1Digest fingerprint = openpgp_fingerprint(pub, hit.timestamp);
                if (!pattern_matches(pattern, fingerprint)) {
                    session.warn("warning: discarded a GPU result that failed CPU verification");
                    continue;
                }
                if (!emit_result(session, options, found + 1, batch.seeds[hit.key], pub, hit.timestamp, fingerprint)) {
                    failed = true;
                    break;
                }
                exported[hit.key] = true;
                --remaining;
                secure_wipe(batch.seeds[hit.key].data(), batch.seeds[hit.key].size());
                ++found;
            }
        }
        keys_done += keys_per_launch;
        session.set_detail("KEYS", std::to_string(keys_done) + " random keys searched");
        wipe_batch(batch);
    }

    queue.close();
    for (std::thread& worker : workers) {
        worker.join();
    }

    session.finish(failed);
    secure_scrub_stack();
    return ((found > 0 || session.ended_by_duration()) && !failed) ? 0 : 1;
}

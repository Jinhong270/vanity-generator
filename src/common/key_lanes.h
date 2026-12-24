#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <system_error>
#include <thread>
#include <vector>

template <typename Work>
void parallel_lanes(size_t count, unsigned threads, Work work)
{
    const size_t workers = std::min<size_t>(count, threads ? threads : std::thread::hardware_concurrency());
    if (workers <= 1) {
        for (size_t i = 0; i < count; ++i) {
            work(i);
        }
        return;
    }
    std::atomic<size_t> next{0};
    const auto run = [&] {
        for (;;) {
            const size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= count) {
                return;
            }
            work(i);
        }
    };
    std::vector<std::jthread> pool;
    pool.reserve(workers - 1);
    for (size_t i = 1; i < workers; ++i) {
        try {
            pool.emplace_back(run);
        } catch (const std::system_error&) {
            break;
        }
    }
    run();
}

inline uint64_t collect_key_hits(const std::vector<uint32_t>& steps, uint32_t batches, uint32_t batch_size, std::vector<uint32_t>& lanes)
{
    lanes.clear();
    uint64_t completed = steps.size() * static_cast<uint64_t>(batches);
    for (uint32_t i = 0; i < steps.size(); ++i) {
        if (steps[i]) {
            lanes.push_back(i);
            completed -= batches - (1 + (steps[i] - 1) / batch_size);
        }
    }
    return completed * batch_size;
}

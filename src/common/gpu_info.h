#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <string>

struct GpuInfo {
    std::string name;
    bool opencl = false;
    bool nvidia = true;
    int major = 0;
    int minor = 0;
    int multiprocessors = 0;
    uint64_t memory_bytes = 0;
    std::string pci_bus_id;

    uint32_t key_lanes(uint32_t per_sm = 512) const
    {
        const auto units = static_cast<uint32_t>(multiprocessors);
        if (opencl && !nvidia) {
            return std::min(16384u, std::max(1024u, units * 128u));
        }
        return std::max(1024u, units * per_sm);
    }

    uint32_t search_lanes(double expected, uint32_t wanted, uint32_t per_sm = 512) const
    {
        const double lanes = std::max(2.0 * wanted, std::sqrt(expected * wanted));
        const double rounded = std::max(256.0, std::ceil(lanes / 128.0) * 128.0);
        return static_cast<uint32_t>(std::min<double>(key_lanes(per_sm), rounded));
    }

    uint32_t mnemonic_batch(double target, uint32_t capacity) const
    {
        const uint32_t group = nvidia ? key_lanes() : 128u;
        const double quantum = target >= group ? group : 128u;
        const double rounded = std::max(256.0, std::round(target / quantum) * quantum);
        return static_cast<uint32_t>(std::min<double>(rounded, capacity));
    }

    std::string description() const
    {
        if (opencl) {
            return name + " (OpenCL, " + std::to_string(multiprocessors) + " compute units)";
        }
        return name + " (CUDA, sm_" + std::to_string(major) + std::to_string(minor) + ", " +
               std::to_string(multiprocessors) + " multiprocessors)";
    }
};

#pragma once

#include <algorithm>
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

    uint32_t key_lanes() const
    {
        const auto units = static_cast<uint32_t>(multiprocessors);
        if (opencl) {
            return std::min(16384u, std::max(1024u, units * 128u));
        }
        return std::max(1024u, units * 512u);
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

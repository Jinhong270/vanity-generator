#pragma once

#include <string>

struct GpuInfo {
    std::string name;
    int major = 0;
    int minor = 0;
    int multiprocessors = 0;
    std::string pci_bus_id;
};

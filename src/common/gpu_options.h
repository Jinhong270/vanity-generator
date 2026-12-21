#pragma once

#include <iosfwd>
#include <string>

struct GpuOptions {
    int device = 0;
    bool opencl = false;
    bool force = false;
    bool no_gpu_sweep = false;

    bool validate(std::string& error) const;
};

void print_gpu_usage(std::ostream& out);

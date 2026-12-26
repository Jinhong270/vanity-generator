#include "gpu_options.h"

#include <ostream>

bool GpuOptions::validate(std::string& error) const
{
    if (force && !opencl) {
        error = "--force requires --opencl";
        return false;
    }
    return true;
}

void print_gpu_usage(std::ostream& out)
{
    out << "\nGPU options (gpg, eth, tron, sol, ton and onion):\n"
           "  --benchmark, -b    measure GPU speed for all cases or one command. See help benchmark.\n"
           "  --device <n>       GPU index, default 0. CUDA devices come first in automatic mode.\n"
           "  --opencl           select an OpenCL GPU by index. Requires --force if CUDA is available.\n"
           "                     OpenCL caches compiled kernels in ./kernels for later runs.\n"
           "  --force            skip CUDA detection with --opencl, including on NVIDIA without CUDA\n"
           "                     GPUs without CUDA support use OpenCL automatically.\n";
}

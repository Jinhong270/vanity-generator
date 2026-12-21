#pragma once

#include "gpu_options.h"

enum class CudaStatus { Ready, Unavailable, Unsupported, NotBuilt };
enum class GpuDecision { Cuda, OpenCL, Fallback, RequireForce, InstallCuda, RequireCudaBuild };

inline GpuDecision choose_backend(const GpuOptions& options, bool nvidia, CudaStatus status)
{
    if (options.opencl && options.force) {
        return GpuDecision::OpenCL;
    }
    if (!nvidia || status == CudaStatus::Unsupported) {
        return options.opencl ? GpuDecision::OpenCL : GpuDecision::Fallback;
    }
    if (status == CudaStatus::NotBuilt) {
        return GpuDecision::RequireCudaBuild;
    }
    if (status == CudaStatus::Unavailable) {
        return GpuDecision::InstallCuda;
    }
    return options.opencl ? GpuDecision::RequireForce : GpuDecision::Cuda;
}

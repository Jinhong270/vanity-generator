#pragma once

#include "gpu_backend.h"
#include "gpu_policy.h"

struct CudaProbe {
    int count = 0;
    CudaStatus status = CudaStatus::NotBuilt;
    GpuInfo info;
    std::string problem;
};

CudaProbe probe_cuda(int device);
void cuda_scrub_device_memory();
std::unique_ptr<GpuBackend> open_cuda(GpuTask task, GpuInfo info, bool sweep, std::string& error);

#pragma once

#include "../common/gpu_backend.h"

struct _cl_device_id;
struct _cl_platform_id;

enum class OpenClScope { UsableGpus, All };

struct OpenClDevice {
    _cl_platform_id* platform = nullptr;
    _cl_device_id* id = nullptr;
    GpuInfo info;
    std::string type = "GPU";
    std::string problem;
};

std::vector<OpenClDevice> opencl_devices(std::string& error, OpenClScope scope = OpenClScope::UsableGpus);
std::unique_ptr<GpuBackend> open_opencl(const OpenClDevice& device, GpuTask task, std::string& error);

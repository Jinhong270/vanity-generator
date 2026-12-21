#pragma once

#include "../common/gpu_backend.h"

struct _cl_device_id;
struct _cl_platform_id;

struct OpenClDevice {
    _cl_platform_id* platform = nullptr;
    _cl_device_id* id = nullptr;
    GpuInfo info;
};

std::vector<OpenClDevice> opencl_devices(std::string& error);
std::unique_ptr<GpuBackend> open_opencl(const OpenClDevice& device, GpuTask task, std::string& error);

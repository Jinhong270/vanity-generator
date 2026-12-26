#pragma once

#include "opencl_api.h"
#include "opencl_backend.h"

constexpr uint32_t kOpenClMaxHits = 256;

cl_kernel build_search_kernel(cl_context context, const OpenClDevice& device, GpuTask task, cl_kernel& advance, std::string& error);

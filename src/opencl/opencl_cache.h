#pragma once

#include "opencl_api.h"
#include "opencl_backend.h"

#include <memory>

class OpenClCache {
public:
    OpenClCache(const OpenClDevice& device, const std::string& source);
    cl_program load(cl_context context, const char* options) const;
    bool save(cl_program program, const char* options) const;

private:
    cl_device_id device_;
    std::string identity_;
    std::unique_ptr<void, decltype(&CloseHandle)> directory_{nullptr, CloseHandle};
};

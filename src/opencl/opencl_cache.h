#pragma once

#include "opencl_api.h"
#include "opencl_backend.h"

#include <memory>

class OpenClCache {
public:
    OpenClCache(const OpenClDevice& device, const std::string& source);
    ~OpenClCache();
    OpenClCache(const OpenClCache&) = delete;
    OpenClCache& operator=(const OpenClCache&) = delete;
    cl_program load(cl_context context, const char* options) const;
    bool save(cl_program program, const char* options) const;

private:
    cl_device_id device_;
    std::string identity_;
#if defined(_WIN32)
    std::unique_ptr<void, decltype(&CloseHandle)> directory_{nullptr, CloseHandle};
#else
    int directory_ = -1;
#endif
};

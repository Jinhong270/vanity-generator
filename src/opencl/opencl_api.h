#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#define CL_TARGET_OPENCL_VERSION 120
#include <CL/cl.h>
#include <CL/cl_ext.h>
#include <string>

#define VG_OPENCL_FUNCTIONS(F) \
    F(clGetPlatformIDs) \
    F(clGetPlatformInfo) \
    F(clGetDeviceIDs) \
    F(clGetDeviceInfo) \
    F(clCreateContext) \
    F(clReleaseContext) \
    F(clCreateCommandQueue) \
    F(clReleaseCommandQueue) \
    F(clCreateProgramWithSource) \
    F(clCreateProgramWithBinary) \
    F(clBuildProgram) \
    F(clGetProgramInfo) \
    F(clGetProgramBuildInfo) \
    F(clReleaseProgram) \
    F(clCreateKernel) \
    F(clReleaseKernel) \
    F(clSetKernelArg) \
    F(clCreateBuffer) \
    F(clReleaseMemObject) \
    F(clEnqueueWriteBuffer) \
    F(clEnqueueReadBuffer) \
    F(clEnqueueFillBuffer) \
    F(clEnqueueNDRangeKernel) \
    F(clFinish)

struct OpenClApi {
    HMODULE module = nullptr;
    std::string error;

#define VG_DECLARE(name) decltype(&::name) name = nullptr;
    VG_OPENCL_FUNCTIONS(VG_DECLARE)
#undef VG_DECLARE

    OpenClApi()
    {
        module = LoadLibraryExW(L"OpenCL.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (module == nullptr) {
            error = "OpenCL.dll was not found. Install your GPU vendor's OpenCL driver";
            return;
        }
#define VG_BIND(name) \
        name = reinterpret_cast<decltype(name)>(GetProcAddress(module, #name)); \
        if (!name) { error = "OpenCL 1.2 is required. Missing " #name " in OpenCL.dll"; return; }
        VG_OPENCL_FUNCTIONS(VG_BIND)
#undef VG_BIND
    }

    ~OpenClApi()
    {
        if (module) {
            FreeLibrary(module);
        }
    }

    OpenClApi(const OpenClApi&) = delete;
    OpenClApi& operator=(const OpenClApi&) = delete;
};

#undef VG_OPENCL_FUNCTIONS

inline const OpenClApi& opencl_api()
{
    static const OpenClApi api;
    return api;
}

inline bool cl_check(cl_int status, const char* operation, std::string& error)
{
    if (status == CL_SUCCESS) {
        return true;
    }
    error = std::string("OpenCL ") + operation + " failed (error " + std::to_string(status) + ")";
    return false;
}

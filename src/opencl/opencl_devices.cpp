#include "opencl_backend.h"
#include "opencl_api.h"

#include <cstdio>
#include <utility>

namespace {

template <typename T>
bool query(cl_device_id id, cl_device_info key, T& value)
{
    return opencl_api().clGetDeviceInfo(id, key, sizeof(value), &value, nullptr) == CL_SUCCESS;
}

std::string device_text(cl_device_id id, cl_device_info key)
{
    const auto& api = opencl_api();
    size_t size = 0;
    if (api.clGetDeviceInfo(id, key, 0, nullptr, &size) != CL_SUCCESS || size == 0) {
        return {};
    }
    std::string value(size, '\0');
    if (api.clGetDeviceInfo(id, key, size, value.data(), nullptr) != CL_SUCCESS) {
        return {};
    }
    while (!value.empty() && (value.back() == '\0' || value.back() == ' ')) {
        value.pop_back();
    }
    return value;
}

std::string pci_bus_id(cl_device_id id)
{
    cl_device_pci_bus_info_khr pci{};
    if (!query(id, CL_DEVICE_PCI_BUS_INFO_KHR, pci)) {
        return {};
    }
    char text[48] = {};
    std::snprintf(text, sizeof(text), "%04X:%02X:%02X.%X", pci.pci_domain, pci.pci_bus, pci.pci_device, pci.pci_function);
    return text;
}

const char* device_type(cl_device_id id)
{
    cl_device_type type = 0;
    if (!query(id, CL_DEVICE_TYPE, type)) {
        return "Unknown";
    }
    if (type & CL_DEVICE_TYPE_GPU) {
        return "GPU";
    }
    if (type & CL_DEVICE_TYPE_CPU) {
        return "CPU";
    }
    if (type & CL_DEVICE_TYPE_ACCELERATOR) {
        return "Accelerator";
    }
    if (type & CL_DEVICE_TYPE_CUSTOM) {
        return "Custom";
    }
    return "Unknown";
}

std::string gpu_problem(const OpenClDevice& device)
{
    cl_bool available = 0, compiler = 0, little = 0;
    if (!query(device.id, CL_DEVICE_AVAILABLE, available) || !available || !device.info.multiprocessors) {
        return "OpenCL GPU " + device.info.name + " is unavailable";
    }
    if (!query(device.id, CL_DEVICE_ENDIAN_LITTLE, little) || !little) {
        return "OpenCL requires a little-endian GPU";
    }
    const auto version = device_text(device.id, CL_DEVICE_OPENCL_C_VERSION);
    if (!query(device.id, CL_DEVICE_COMPILER_AVAILABLE, compiler) || !compiler || version.empty() ||
        version.starts_with("OpenCL C 1.0") || version.starts_with("OpenCL C 1.1")) {
        return device.info.name + " needs a driver with an OpenCL C 1.2 or newer compiler";
    }
    return {};
}

}

std::vector<OpenClDevice> opencl_devices(std::string& error, OpenClScope scope)
{
    const auto& api = opencl_api();
    if (!api.error.empty()) {
        error = api.error;
        return {};
    }
    cl_uint count = 0;
    const cl_int status = api.clGetPlatformIDs(0, nullptr, &count);
    if (status == CL_PLATFORM_NOT_FOUND_KHR || (status == CL_SUCCESS && count == 0)) {
        error = "no OpenCL platform found. Install your GPU vendor's OpenCL driver";
        return {};
    }
    if (!cl_check(status, "platform count", error)) {
        return {};
    }
    std::vector<cl_platform_id> platforms(count);
    if (!cl_check(api.clGetPlatformIDs(count, platforms.data(), nullptr), "platform enumeration", error)) {
        return {};
    }

    std::vector<OpenClDevice> result;
    std::string failure;
    const bool all = scope == OpenClScope::All;
    const cl_device_type types = all ? CL_DEVICE_TYPE_ALL : CL_DEVICE_TYPE_GPU;
    for (cl_platform_id platform : platforms) {
        cl_uint size = 0;
        cl_int rc = api.clGetDeviceIDs(platform, types, 0, nullptr, &size);
        if (rc == CL_DEVICE_NOT_FOUND || !cl_check(rc, "device count", failure) || size == 0) {
            continue;
        }
        std::vector<cl_device_id> ids(size);
        if (!cl_check(api.clGetDeviceIDs(platform, types, size, ids.data(), nullptr), "device enumeration", failure)) {
            continue;
        }
        for (cl_device_id id : ids) {
            OpenClDevice device;
            device.platform = platform;
            device.id = id;
            if (all) {
                device.type = device_type(id);
            }
            device.info.opencl = true;
            device.info.name = device_text(id, CL_DEVICE_NAME);
            cl_uint vendor = 0;
            query(id, CL_DEVICE_VENDOR_ID, vendor);
            device.info.nvidia = vendor == 0x10DE || device_text(id, CL_DEVICE_VENDOR).find("NVIDIA") != std::string::npos;
            cl_uint units = 0;
            if (query(id, CL_DEVICE_MAX_COMPUTE_UNITS, units)) {
                device.info.multiprocessors = static_cast<int>(units);
            }
            if (device.type == "GPU") {
                device.problem = gpu_problem(device);
                if (!all && !device.problem.empty()) {
                    failure = std::move(device.problem);
                    continue;
                }
            }
            query(id, CL_DEVICE_GLOBAL_MEM_SIZE, device.info.memory_bytes);
            device.info.pci_bus_id = pci_bus_id(id);
            result.push_back(std::move(device));
        }
    }
    if (result.empty() && all) {
        error = failure.empty() ? "no OpenCL devices found" : failure;
    } else if (result.empty()) {
        error = failure.empty() ? "no OpenCL GPU found. Install your GPU vendor's OpenCL 1.2 or newer driver" : failure;
    }
    return result;
}

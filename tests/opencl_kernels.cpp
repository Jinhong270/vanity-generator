#include "../src/opencl/opencl_program.h"

#include <iostream>

namespace {

bool compile_all(const OpenClDevice& device)
{
    const auto& api = opencl_api();
    const cl_context_properties properties[] = {
        CL_CONTEXT_PLATFORM, reinterpret_cast<cl_context_properties>(device.platform), 0
    };
    cl_int status = CL_SUCCESS;
    auto context = api.clCreateContext(properties, 1, &device.id, nullptr, nullptr, &status);
    if (!context) {
        std::cerr << "Cannot create context for " << device.info.name << " (error " << status << ")\n";
        return false;
    }
    constexpr GpuTask tasks[] = {
        GpuTask::Gpg, GpuTask::EthKey, GpuTask::EthMnemonic, GpuTask::TronKey, GpuTask::TronMnemonic,
        GpuTask::Onion, GpuTask::SolKey, GpuTask::SolMnemonic, GpuTask::TonKey, GpuTask::TonMnemonic
    };
    for (const auto task : tasks) {
        std::string error;
        cl_kernel advance = nullptr;
        const auto kernel = build_search_kernel(context, device, task, advance, error);
        if (!kernel) {
            std::cerr << device.info.name << " task " << static_cast<int>(task) << " failed with " << error << "\n";
            api.clReleaseContext(context);
            return false;
        }
        if (advance) {
            api.clReleaseKernel(advance);
        }
        api.clReleaseKernel(kernel);
    }
    api.clReleaseContext(context);
    return true;
}

}

int main()
{
    std::string error;
    bool tested = false;
    for (const auto& device : opencl_devices(error, OpenClScope::All)) {
        cl_bool compiler = CL_FALSE;
        if (!device.problem.empty() ||
            opencl_api().clGetDeviceInfo(device.id, CL_DEVICE_COMPILER_AVAILABLE, sizeof(compiler), &compiler, nullptr) != CL_SUCCESS ||
            !compiler) {
            continue;
        }
        if (!compile_all(device)) {
            return 1;
        }
        tested = true;
    }
    if (!tested) {
        std::cout << "No available OpenCL compiler. " << error << "\n";
        return 77;
    }
    return 0;
}

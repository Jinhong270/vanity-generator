#include <cassert>
#include <iostream>
#include <sstream>
#include <utility>

#include "../src/common/cuda_backend.h"
#include "../src/opencl/opencl_backend.h"

namespace {

std::vector<CudaProbe> cuda_devices;
std::vector<OpenClDevice> cl_devices;
std::string selected;
int cuda_calls = 0;
int cl_calls = 0;

OpenClDevice device(const std::string& name, bool nvidia, const std::string& pci)
{
    OpenClDevice result;
    result.info.name = name;
    result.info.nvidia = nvidia;
    result.info.pci_bus_id = pci;
    return result;
}

void check(GpuOptions options, const std::string& backend, const std::string& problem = {}, bool fallback = false)
{
    selected.clear();
    cuda_calls = cl_calls = 0;
    std::ostringstream notes;
    auto* saved = std::cerr.rdbuf(notes.rdbuf());
    std::string error;
    open_gpu(options, GpuTask::Gpg, error);
    std::cerr.rdbuf(saved);
    assert(selected == backend);
    assert(problem.empty() ? error.empty() : error.find(problem) != std::string::npos);
    assert((notes.str().find("Falling back to OpenCL") != std::string::npos) == fallback);
    if (options.force) {
        assert(cuda_calls == 0);
    }
    if (backend == "CUDA" || problem == "CUDA is available") {
        assert(cl_calls == 0);
    }
}

}

CudaProbe probe_cuda(int index)
{
    ++cuda_calls;
    CudaProbe result;
    result.status = CudaStatus::Unavailable;
    if (static_cast<size_t>(index) < cuda_devices.size()) {
        result = cuda_devices[index];
    }
    result.count = static_cast<int>(cuda_devices.size());
    return result;
}

std::unique_ptr<GpuBackend> open_cuda(GpuTask, GpuInfo, bool, std::string&)
{
    selected = "CUDA";
    return nullptr;
}

std::vector<OpenClDevice> opencl_devices(std::string& error)
{
    ++cl_calls;
    if (cl_devices.empty()) {
        error = "no OpenCL GPU";
    }
    return cl_devices;
}

std::unique_ptr<GpuBackend> open_opencl(const OpenClDevice& card, GpuTask, std::string&)
{
    selected = card.info.name;
    return nullptr;
}

int main()
{
    const OpenClDevice nvidia = device("NVIDIA", true, "0000:0A:00.0");
    const OpenClDevice amd = device("AMD", false, "0000:03:00.0");
    const OpenClDevice intel = device("Intel", false, "0000:00:02.0");
    const GpuOptions automatic{};
    const GpuOptions opencl{0, true};
    const GpuOptions forced{0, true, true};
    assert(choose_backend(automatic, true, CudaStatus::NotBuilt) == GpuDecision::RequireCudaBuild);

    check({0, false, true}, "", "--force requires --opencl");
    check(forced, "", "no OpenCL GPU");

    cl_devices = {amd, intel};
    check(automatic, "AMD", "", true);
    check({1}, "Intel", "", true);
    check(opencl, "AMD");
    check({1, true}, "Intel");
    check({2}, "", "out of range");

    cl_devices = {nvidia};
    check(automatic, "", "Install or update");
    check(opencl, "", "--opencl --force");
    check(forced, "NVIDIA");

    cuda_devices = {{1, CudaStatus::Ready, nvidia.info}};
    check(automatic, "CUDA");
    check(opencl, "", "CUDA is available");
    check(forced, "NVIDIA");
    check({1}, "", "out of range");

    cl_devices = {intel, nvidia, amd};
    check(automatic, "CUDA");
    check({1}, "Intel", "", true);
    check({2}, "AMD", "", true);
    check({2, true}, "", "CUDA is available");
    check({2, true, true}, "AMD");
    check({3, true, true}, "", "out of range");

    cuda_devices[0].status = CudaStatus::Unsupported;
    cuda_devices[0].info.pci_bus_id = "0000:0a:00.0";
    check(automatic, "NVIDIA", "", true);
    cuda_devices.push_back({2, CudaStatus::Ready, nvidia.info});
    check(opencl, "", "CUDA is available");
    cl_devices = {intel, amd};
    check(automatic, "", "no matching OpenCL GPU");
    std::cout << "GPU backend selection tests passed.\n";
}

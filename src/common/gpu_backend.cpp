#include "gpu_backend.h"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dxgi.h>
#include <wrl/client.h>
#else
#include <filesystem>
#include <fstream>
#endif

#include <algorithm>
#include <future>
#include <iostream>
#include <utility>

#include "command.h"
#include "cuda_backend.h"
#include "../opencl/opencl_backend.h"

namespace {

bool has_nvidia_adapter()
{
#if defined(_WIN32)
    using Microsoft::WRL::ComPtr;
    ComPtr<IDXGIFactory1> factory;
    if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) {
        return false;
    }
    for (UINT i = 0;; ++i) {
        ComPtr<IDXGIAdapter1> adapter;
        if (FAILED(factory->EnumAdapters1(i, &adapter))) {
            return false;
        }
        DXGI_ADAPTER_DESC1 desc{};
        if (SUCCEEDED(adapter->GetDesc1(&desc)) && desc.VendorId == 0x10DE && !(desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE)) {
            return true;
        }
    }
#else
    namespace fs = std::filesystem;
    std::error_code ec;
    for (fs::directory_iterator it("/sys/bus/pci/devices", ec), end; !ec && it != end; it.increment(ec)) {
        unsigned vendor = 0, device_class = 0;
        if (std::ifstream(it->path() / "vendor") >> std::hex >> vendor && vendor == 0x10de &&
            std::ifstream(it->path() / "class") >> std::hex >> device_class && (device_class >> 16) == 0x03) {
            return true;
        }
    }
    return fs::exists("/dev/nvidiactl", ec) || fs::exists("/usr/lib/wsl/lib/libcuda.so.1", ec);
#endif
}

std::string cuda_error(GpuDecision decision, const std::string& detail)
{
    std::string message;
    if (decision == GpuDecision::RequireForce) {
        message = "CUDA is available. Omit --opencl to use CUDA";
    } else if (decision == GpuDecision::RequireCudaBuild) {
        message = "NVIDIA GPU detected. Install the CUDA-enabled build and a compatible NVIDIA driver";
    } else {
        message = "NVIDIA GPU detected but CUDA is unavailable";
        if (!detail.empty()) {
            message += " (" + detail + ")";
        }
        message += ". Install or update the NVIDIA driver with CUDA support";
    }
    return message + ", or use --opencl --force to run OpenCL";
}

void print_device(std::ostream& out, int index, const GpuInfo& info, const std::string& type, const std::string& problem)
{
    out << "  [" << (index < 0 ? "-" : std::to_string(index)) << "] "
        << (info.name.empty() ? "Unknown device" : info.name) << " (" << type;
    if (info.major) {
        out << ", sm_" << info.major << info.minor;
    }
    if (info.multiprocessors) {
        out << ", " << info.multiprocessors << (info.opencl ? " compute units" : " multiprocessors");
    }
    if (info.memory_bytes) {
        out << ", " << info.memory_bytes / (1024 * 1024) << " MiB";
    }
    if (!info.pci_bus_id.empty()) {
        out << ", PCI " << info.pci_bus_id;
    }
    out << ")";
    if (!problem.empty()) {
        out << " - " << problem;
    }
    out << "\n";
}

}

void print_gpu_devices(std::ostream& out)
{
    out << "OpenCL:\n";
    std::string error;
    const auto devices = opencl_devices(error, OpenClScope::All);
    if (devices.empty()) {
        out << "  " << error << "\n";
    }
    int index = 0;
    for (const auto& device : devices) {
        const bool selectable = device.type == "GPU" && device.problem.empty();
        print_device(out, selectable ? index++ : -1, device.info, device.type, device.problem);
    }

    out << "\nCUDA:\n";
#ifdef VG_WITH_CUDA
    auto cuda = probe_cuda(0);
    const int count = cuda.count;
    if (count == 0) {
        out << "  " << (cuda.problem.empty() ? "no CUDA devices found" : cuda.problem) << "\n";
    }
    for (int i = 0; i < count; ++i) {
        if (i != 0) {
            cuda = probe_cuda(i);
        }
        print_device(out, i, cuda.info, "GPU", cuda.problem);
    }
#else
    out << "  CUDA support is not included in this build\n";
#endif
}

std::unique_ptr<GpuBackend> open_gpu(const GpuOptions& options, GpuTask task, std::string& error)
{
    if (!options.validate(error)) {
        return nullptr;
    }
    CudaProbe cuda;
#ifdef VG_WITH_CUDA
    if (!options.force) {
        cuda = probe_cuda(options.opencl ? 0 : options.device);
        if (options.opencl) {
            for (int i = 1; i < cuda.count && cuda.status != CudaStatus::Ready; ++i) {
                auto other = probe_cuda(i);
                if (other.status == CudaStatus::Ready) {
                    cuda = std::move(other);
                }
            }
        }
        const auto decision = choose_backend(options, true, cuda.status);
        if (decision == GpuDecision::Cuda) {
            return open_cuda(task, std::move(cuda.info), !options.no_gpu_sweep, error);
        }
        if (decision == GpuDecision::RequireForce ||
            (decision == GpuDecision::InstallCuda && !options.opencl && options.device < cuda.count)) {
            error = cuda_error(decision, cuda.problem);
            return nullptr;
        }
    }
#endif

    std::string cl_error;
    auto devices = opencl_devices(cl_error);
    int index = options.device;
    if (!options.opencl && cuda.status == CudaStatus::Unsupported) {
        const auto match = std::find_if(devices.begin(), devices.end(), [&](const OpenClDevice& device) {
            if (!device.info.nvidia) {
                return false;
            }
            if (!cuda.info.pci_bus_id.empty() && !device.info.pci_bus_id.empty()) {
                return ascii_lower(cuda.info.pci_bus_id) == ascii_lower(device.info.pci_bus_id);
            }
            return cuda.info.name == device.info.name;
        });
        if (match == devices.end()) {
            error = "this build has no compatible CUDA kernel for " + cuda.info.name + " and no matching OpenCL GPU was found";
            return nullptr;
        }
        index = static_cast<int>(match - devices.begin());
    } else if (!options.opencl && cuda.count > 0) {
        index -= cuda.count;
        std::erase_if(devices, [](const OpenClDevice& device) { return device.info.nvidia; });
    }
    if (index < 0 || static_cast<size_t>(index) >= devices.size()) {
        if (devices.empty() && cuda.count == 0) {
            if (!options.force && index == 0 && has_nvidia_adapter()) {
                error = cuda_error(choose_backend(options, true, cuda.status), cuda.problem);
            } else {
                error = cl_error;
            }
        } else {
            const auto total = devices.size() + (options.opencl ? 0 : cuda.count);
            error = "device index out of range, " + std::to_string(total) + " GPU(s) available";
        }
        return nullptr;
    }
    const OpenClDevice& device = devices[index];
    const GpuDecision decision = choose_backend(options, device.info.nvidia, cuda.status);
    if (decision == GpuDecision::Fallback) {
        std::cerr << "note: " << device.info.name
                  << (device.info.nvidia ? " has no compatible CUDA kernel in this build." : " does not support CUDA.")
                  << " Falling back to OpenCL.\n";
    } else if (decision != GpuDecision::OpenCL) {
        error = cuda_error(decision, cuda.problem);
        return nullptr;
    }
    return open_opencl(device, task, error);
}

std::unique_ptr<GpuBackend> open_checked_gpu(const GpuOptions& options, GpuTask task, bool (*check)(std::string&), std::string& error)
{
    std::string cpu_error;
    auto checked = std::async(check, std::ref(cpu_error));
    auto gpu = open_gpu(options, task, error);
    if (!checked.get() && gpu) {
        error = "CPU self-test failed: " + cpu_error;
        return nullptr;
    }
    return gpu;
}

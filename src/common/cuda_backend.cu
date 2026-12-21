#include "cuda_backend.h"

#include <cuda_runtime.h>
#include <utility>

#include "../eth/gpu_eth.h"
#include "../gpg/gpu.h"
#include "../onion/gpu_onion.h"

namespace {

__global__ void check_image() {}

class CudaBackend final : public GpuBackend {
public:
    CudaBackend(GpuTask task, bool sweep) : task_(task), sweep_(sweep) {}

    ~CudaBackend() override
    {
        if (task_ == GpuTask::Gpg) {
            gpu_shutdown();
        } else if (task_ == GpuTask::Onion) {
            gpu_onion_shutdown();
        } else {
            gpu_eth_shutdown(sweep_);
        }
    }

    bool run_gpg(const std::vector<uint32_t>& keys, uint32_t count, uint32_t first, uint64_t span, const Sha1Target& target,
                 std::vector<GpuHit>& hits, uint32_t& total, std::string& error) override
    {
        return gpu_run(keys, count, first, span, target, hits, total, error);
    }

    bool prepare_keys(uint32_t count, std::string& error) override
    {
        return task_ == GpuTask::Onion ? gpu_onion_prepare(count, error) : gpu_eth_key_prepare(count, error);
    }

    bool load_keys(uint32_t first, uint32_t count, const uint32_t* points, std::string& error) override
    {
        return task_ == GpuTask::Onion ? gpu_onion_load(first, count, points, error) : gpu_eth_key_load(first, count, points, error);
    }

    bool run_keys(uint32_t count, uint32_t batches, const EthTarget& target, std::vector<uint32_t>& steps, std::string& error) override
    {
        return gpu_eth_key_run(count, batches, target, steps, error);
    }

    bool run_keys(uint32_t count, uint32_t batches, const TronTarget& target, std::vector<uint32_t>& steps, std::string& error) override
    {
        return gpu_tron_key_run(count, batches, target, steps, error);
    }

    bool run_keys(uint32_t count, uint32_t batches, const OnionTarget& target, std::vector<uint32_t>& steps, std::string& error) override
    {
        return gpu_onion_run(count, batches, target, steps, error);
    }

    bool prepare_mnemonic(uint32_t count, uint32_t entropy_len, std::string& error) override
    {
        return gpu_eth_mnemonic_prepare(count, entropy_len, error);
    }

    bool run_mnemonic(const uint8_t* entropy, uint32_t count, const EthMnemonicParams& params, const TronTarget* tron,
                      std::vector<uint32_t>& hits, uint32_t& total, std::string& error) override
    {
        if (tron != nullptr) {
            return gpu_tron_mnemonic_run(entropy, count, params, *tron, hits, total, error);
        }
        return gpu_eth_mnemonic_run(entropy, count, params, hits, total, error);
    }

private:
    GpuTask task_;
    bool sweep_;
};

}

CudaProbe probe_cuda(int device)
{
    CudaProbe probe;
    probe.status = CudaStatus::Unavailable;
    cudaError_t status = cudaGetDeviceCount(&probe.count);
    if (status != cudaSuccess || device < 0 || device >= probe.count) {
        if (status != cudaSuccess) {
            probe.count = 0;
            probe.problem = cudaGetErrorString(status);
            cudaGetLastError();
        }
        return probe;
    }

    cudaDeviceProp properties{};
    status = cudaGetDeviceProperties(&properties, device);
    if (status == cudaSuccess) {
        probe.info.name = properties.name;
        probe.info.major = properties.major;
        probe.info.minor = properties.minor;
        probe.info.multiprocessors = properties.multiProcessorCount;
        probe.info.memory_bytes = properties.totalGlobalMem;
        char bus[64] = {};
        if (cudaDeviceGetPCIBusId(bus, sizeof(bus), device) == cudaSuccess) {
            probe.info.pci_bus_id = bus;
        } else {
            cudaGetLastError();
        }
        status = cudaSetDevice(device);
    }
    if (status == cudaSuccess) {
        cudaSetDeviceFlags(cudaDeviceScheduleBlockingSync);
        cudaGetLastError();
        cudaFuncAttributes attributes{};
        status = cudaFuncGetAttributes(&attributes, check_image);
    }
    if (status == cudaSuccess) {
        probe.status = CudaStatus::Ready;
    } else {
        if (status == cudaErrorNoKernelImageForDevice || status == cudaErrorInvalidDeviceFunction) {
            probe.status = CudaStatus::Unsupported;
        }
        probe.problem = cudaGetErrorString(status);
        cudaGetLastError();
    }
    return probe;
}

std::unique_ptr<GpuBackend> open_cuda(GpuTask task, GpuInfo info, bool sweep, std::string& error)
{
    auto backend = std::make_unique<CudaBackend>(task, sweep);
    backend->info = std::move(info);
    if (task == GpuTask::Gpg && !gpu_gpg_prepare(error)) {
        return nullptr;
    }
    return backend;
}

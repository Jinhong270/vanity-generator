#include "cuda_backend.h"

#include <cuda_runtime.h>
#include <algorithm>
#include <utility>

#include "../eth/gpu_eth.h"
#include "../gpg/gpu.h"
#include "../onion/gpu_onion.h"
#include "gpu_ed25519.h"

namespace {

constexpr size_t kScrubChunk = static_cast<size_t>(256) << 20;
constexpr size_t kScrubMinChunk = static_cast<size_t>(16) << 20;
constexpr size_t kScrubReserve = static_cast<size_t>(512) << 20;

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
        } else if (ed25519_task(task_)) {
            gpu_ed25519_shutdown(sweep_);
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

    bool prepare_ed25519(uint32_t count, const std::vector<uint32_t>& table, std::string& error) override
    {
        return gpu_ed25519_prepare(count, table, task_, error);
    }

    bool run_sol(const uint8_t* seeds, uint32_t count, const SolTarget& target,
                 std::vector<uint8_t>& matches, std::string& error, const MnemonicParams* params) override
    {
        return gpu_ed25519_run(seeds, count, &target, nullptr, matches, error, params, 0);
    }

    bool run_ton(const uint8_t* seeds, uint32_t count, const TonTarget& target, std::vector<uint8_t>& matches,
                 std::string& error, const MnemonicParams* params, uint32_t stage, const StopCheck& stop) override
    {
        return gpu_ed25519_run(seeds, count, nullptr, &target, matches, error, params, stage, stop);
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

void cuda_scrub_device_memory()
{
    int device = 0;
    if (cudaGetDevice(&device) != cudaSuccess) {
        cudaGetLastError();
        return;
    }
    cudaDeviceReset();
    cudaGetLastError();
    if (cudaSetDevice(device) != cudaSuccess) {
        cudaGetLastError();
        return;
    }
    size_t free_bytes = 0;
    size_t total_bytes = 0;
    if (cudaMemGetInfo(&free_bytes, &total_bytes) != cudaSuccess) {
        cudaGetLastError();
        return;
    }
    const size_t reserve = std::max<size_t>(kScrubReserve, total_bytes / 10);
    size_t remaining = free_bytes > reserve ? free_bytes - reserve : 0;
    size_t chunk = kScrubChunk;
    std::vector<void*> blocks;
    while (remaining >= kScrubMinChunk) {
        if (chunk > remaining) {
            chunk = remaining;
        }
        void* pointer = nullptr;
        if (cudaMalloc(&pointer, chunk) != cudaSuccess) {
            cudaGetLastError();
            chunk /= 2;
            if (chunk < kScrubMinChunk) {
                break;
            }
            continue;
        }
        cudaMemset(pointer, 0, chunk);
        blocks.push_back(pointer);
        remaining -= chunk;
    }
    cudaDeviceSynchronize();
    for (void* pointer : blocks) {
        cudaFree(pointer);
    }
    cudaGetLastError();
    cudaDeviceReset();
    cudaGetLastError();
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

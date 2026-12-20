#include "gpu_onion.h"

#include <cuda_runtime.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "onion_host.h"
#include "onion_search.h"

namespace {

constexpr int kKeyBlock = 128;

__constant__ uint32_t c_onion_steps[kOnionTableWords];
__constant__ OnionTarget c_onion_target;

uint32_t* g_points = nullptr;
uint32_t* g_steps = nullptr;
size_t g_points_bytes = 0;
size_t g_steps_bytes = 0;

std::string describe(const char* what, cudaError_t status)
{
    std::string text = what;
    text += ": ";
    text += cudaGetErrorString(status);
    return text;
}

__global__ void __launch_bounds__(kKeyBlock)
onion_key_kernel(uint32_t* __restrict__ points, uint32_t* __restrict__ steps, uint32_t thread_count, uint32_t batches)
{
    const uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= thread_count) {
        return;
    }
    if (steps[tid] != 0u) {
        return;
    }
    steps[tid] = onion_key_thread(points + static_cast<size_t>(tid) * 16, batches, c_onion_steps, c_onion_target);
}

void release_buffer(void* pointer, size_t bytes)
{
    if (pointer != nullptr) {
        if (bytes != 0) {
            cudaMemset(pointer, 0, bytes);
            cudaDeviceSynchronize();
        }
        cudaFree(pointer);
    }
}

}

bool gpu_onion_init(int device, GpuInfo& info, std::string& error)
{
    cudaSetDeviceFlags(cudaDeviceScheduleBlockingSync);
    cudaGetLastError();

    int device_count = 0;
    cudaError_t status = cudaGetDeviceCount(&device_count);
    if (status != cudaSuccess) {
        error = describe("cannot query CUDA devices", status);
        return false;
    }
    if (device_count == 0) {
        error = "no CUDA capable device was found";
        return false;
    }
    if (device < 0 || device >= device_count) {
        error = "device index out of range, " + std::to_string(device_count) + " device(s) available";
        return false;
    }
    status = cudaSetDevice(device);
    if (status != cudaSuccess) {
        error = describe("cannot select the CUDA device", status);
        return false;
    }
    cudaDeviceProp properties;
    status = cudaGetDeviceProperties(&properties, device);
    if (status != cudaSuccess) {
        error = describe("cannot read the CUDA device properties", status);
        return false;
    }
    info.name = properties.name;
    info.major = properties.major;
    info.minor = properties.minor;
    int multiprocessors = 0;
    cudaDeviceGetAttribute(&multiprocessors, cudaDevAttrMultiProcessorCount, device);
    info.multiprocessors = multiprocessors;
    return true;
}

bool gpu_onion_prepare(uint32_t thread_count, std::string& error)
{
    if (thread_count == 0) {
        error = "invalid thread count";
        return false;
    }
    const std::vector<uint32_t>& table = onion_step_table();
    cudaError_t status = cudaMemcpyToSymbol(c_onion_steps, table.data(), table.size() * sizeof(uint32_t));
    if (status != cudaSuccess) {
        error = describe("cannot upload the step table", status);
        return false;
    }
    g_points_bytes = static_cast<size_t>(thread_count) * 16 * sizeof(uint32_t);
    status = cudaMalloc(reinterpret_cast<void**>(&g_points), g_points_bytes);
    if (status != cudaSuccess) {
        error = describe("cannot allocate device memory", status);
        return false;
    }
    g_steps_bytes = static_cast<size_t>(thread_count) * sizeof(uint32_t);
    status = cudaMalloc(reinterpret_cast<void**>(&g_steps), g_steps_bytes);
    if (status != cudaSuccess) {
        error = describe("cannot allocate device memory", status);
        return false;
    }
    status = cudaMemset(g_steps, 0, g_steps_bytes);
    if (status != cudaSuccess) {
        error = describe("cannot clear device memory", status);
        return false;
    }
    return true;
}

bool gpu_onion_load(uint32_t first_thread, uint32_t count, const uint32_t* points, std::string& error)
{
    cudaError_t status = cudaMemcpy(g_points + static_cast<size_t>(first_thread) * 16, points, static_cast<size_t>(count) * 16 * sizeof(uint32_t),
                                    cudaMemcpyHostToDevice);
    if (status != cudaSuccess) {
        error = describe("cannot upload start points", status);
        return false;
    }
    status = cudaMemset(g_steps + first_thread, 0, static_cast<size_t>(count) * sizeof(uint32_t));
    if (status != cudaSuccess) {
        error = describe("cannot reset the search state", status);
        return false;
    }
    return true;
}

bool gpu_onion_run(uint32_t thread_count, uint32_t batches, const OnionTarget& target, std::vector<uint32_t>& steps, std::string& error)
{
    cudaError_t status = cudaMemcpyToSymbol(c_onion_target, &target, sizeof(target));
    if (status != cudaSuccess) {
        error = describe("cannot upload the onion pattern", status);
        return false;
    }
    const dim3 block(kKeyBlock);
    const dim3 grid((thread_count + kKeyBlock - 1) / kKeyBlock);
    onion_key_kernel<<<grid, block>>>(g_points, g_steps, thread_count, batches);
    status = cudaGetLastError();
    if (status != cudaSuccess) {
        error = describe("kernel launch failed", status);
        return false;
    }
    status = cudaDeviceSynchronize();
    if (status != cudaSuccess) {
        error = describe("kernel execution failed", status);
        return false;
    }
    steps.resize(thread_count);
    status = cudaMemcpy(steps.data(), g_steps, static_cast<size_t>(thread_count) * sizeof(uint32_t), cudaMemcpyDeviceToHost);
    if (status != cudaSuccess) {
        error = describe("cannot read the search results", status);
        return false;
    }
    return true;
}

void gpu_onion_shutdown()
{
    cudaDeviceSynchronize();
    release_buffer(g_points, g_points_bytes);
    release_buffer(g_steps, g_steps_bytes);
    g_points = nullptr;
    g_steps = nullptr;
    g_points_bytes = 0;
    g_steps_bytes = 0;
    cudaGetLastError();
}

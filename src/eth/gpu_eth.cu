#include "gpu_eth.h"

#include <cuda_runtime.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "eth_host.h"
#include "eth_search.h"

namespace {

constexpr int kKeyBlock = 128;
constexpr int kMnemonicBlock = 128;
constexpr uint32_t kMaxMnemonicHits = 256;
constexpr size_t kScrubChunk = static_cast<size_t>(256) << 20;
constexpr size_t kScrubMinChunk = static_cast<size_t>(16) << 20;
constexpr size_t kScrubReserve = static_cast<size_t>(512) << 20;

static_assert(sizeof(Aff) == 64, "unexpected affine point size");

__constant__ uint32_t c_multiples[kEthBatch * 16];
__constant__ TronTarget c_tron_target;

struct MnemonicHits {
    uint32_t count;
    uint32_t reserved;
    uint32_t index[kMaxMnemonicHits];
};

uint32_t* g_points = nullptr;
uint32_t* g_steps = nullptr;
uint8_t* g_entropy = nullptr;
size_t g_entropy_bytes = 0;
Aff* g_table = nullptr;
char* g_words = nullptr;
MnemonicHits* g_hits = nullptr;
size_t g_points_bytes = 0;
size_t g_steps_bytes = 0;
size_t g_table_bytes = 0;
size_t g_words_bytes = 0;
size_t g_hits_bytes = 0;
int g_device = 0;
bool g_mnemonic_used = false;

std::string describe(const char* what, cudaError_t status)
{
    std::string text = what;
    text += ": ";
    text += cudaGetErrorString(status);
    return text;
}

__global__ void __launch_bounds__(kKeyBlock)
eth_key_kernel(uint32_t* __restrict__ points, uint32_t* __restrict__ steps, uint32_t thread_count, uint32_t batches, EthTarget target)
{
    const uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= thread_count) {
        return;
    }
    if (steps[tid] != 0u) {
        return;
    }
    steps[tid] = eth_key_thread(points + static_cast<size_t>(tid) * 16, batches, c_multiples, target);
}

__global__ void __launch_bounds__(kKeyBlock)
tron_key_kernel(uint32_t* __restrict__ points, uint32_t* __restrict__ steps, uint32_t thread_count, uint32_t batches)
{
    const uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= thread_count) {
        return;
    }
    if (steps[tid] != 0u) {
        return;
    }
    steps[tid] = eth_key_thread(points + static_cast<size_t>(tid) * 16, batches, c_multiples, c_tron_target);
}

__global__ void __launch_bounds__(kMnemonicBlock)
eth_mnemonic_kernel(const uint8_t* __restrict__ entropy, uint32_t count, EthMnemonicParams params, const char* __restrict__ words,
                    const Aff* __restrict__ table, MnemonicHits* out)
{
    const uint32_t index = blockIdx.x * blockDim.x + threadIdx.x;
    if (index >= count) {
        return;
    }
    uint32_t address[5];
    if (!eth_mnemonic_address(entropy + static_cast<size_t>(index) * params.entropy_len, params, words, table, address)) {
        return;
    }
    if (eth_target_hit(address, params.target)) {
        const uint32_t slot = atomicAdd(&out->count, 1u);
        if (slot < kMaxMnemonicHits) {
            out->index[slot] = index;
        }
    }
}

__global__ void __launch_bounds__(kMnemonicBlock)
tron_mnemonic_kernel(const uint8_t* __restrict__ entropy, uint32_t count, EthMnemonicParams params, const char* __restrict__ words,
                     const Aff* __restrict__ table, MnemonicHits* out)
{
    const uint32_t index = blockIdx.x * blockDim.x + threadIdx.x;
    if (index >= count) {
        return;
    }
    uint32_t address[5];
    if (!tron_mnemonic_address(entropy + static_cast<size_t>(index) * params.entropy_len, params, words, table, address)) {
        return;
    }
    if (address_hit(address, c_tron_target)) {
        const uint32_t slot = atomicAdd(&out->count, 1u);
        if (slot < kMaxMnemonicHits) {
            out->index[slot] = index;
        }
    }
}

bool upload_tron_target(const TronTarget& target, std::string& error)
{
    const cudaError_t status = cudaMemcpyToSymbol(c_tron_target, &target, sizeof(target));
    if (status != cudaSuccess) {
        error = describe("cannot upload the TRON pattern", status);
        return false;
    }
    return true;
}

bool finish_launch(std::string& error)
{
    cudaError_t status = cudaGetLastError();
    if (status != cudaSuccess) {
        error = describe("kernel launch failed", status);
        return false;
    }
    status = cudaDeviceSynchronize();
    if (status != cudaSuccess) {
        error = describe("kernel execution failed", status);
        return false;
    }
    return true;
}

bool finish_key_run(uint32_t thread_count, std::vector<uint32_t>& steps, std::string& error)
{
    if (!finish_launch(error)) {
        return false;
    }
    steps.resize(thread_count);
    const cudaError_t status =
        cudaMemcpy(steps.data(), g_steps, static_cast<size_t>(thread_count) * sizeof(uint32_t), cudaMemcpyDeviceToHost);
    if (status != cudaSuccess) {
        error = describe("cannot read the search results", status);
        return false;
    }
    return true;
}

bool load_mnemonic_batch(const uint8_t* entropy, uint32_t count, uint32_t entropy_len, size_t& bytes, std::string& error)
{
    bytes = static_cast<size_t>(count) * entropy_len;
    if (count == 0 || bytes > g_entropy_bytes) {
        error = "invalid mnemonic batch";
        return false;
    }
    cudaError_t status = cudaMemcpy(g_entropy, entropy, bytes, cudaMemcpyHostToDevice);
    if (status != cudaSuccess) {
        error = describe("cannot upload entropy", status);
        return false;
    }
    status = cudaMemset(g_hits, 0, sizeof(uint32_t));
    if (status != cudaSuccess) {
        error = describe("cannot reset the hit counter", status);
        return false;
    }
    return true;
}

bool finish_mnemonic_run(size_t bytes, std::vector<uint32_t>& hits, uint32_t& total_hits, std::string& error)
{
    if (!finish_launch(error)) {
        return false;
    }
    MnemonicHits host_hits;
    cudaError_t status = cudaMemcpy(&host_hits, g_hits, sizeof(host_hits), cudaMemcpyDeviceToHost);
    if (status != cudaSuccess) {
        error = describe("cannot read the search results", status);
        return false;
    }
    status = cudaMemset(g_entropy, 0, bytes);
    if (status != cudaSuccess) {
        error = describe("cannot clear device memory", status);
        return false;
    }
    total_hits = host_hits.count;
    const uint32_t stored = host_hits.count < kMaxMnemonicHits ? host_hits.count : kMaxMnemonicHits;
    hits.assign(host_hits.index, host_hits.index + stored);
    return true;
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

void scrub_device_memory()
{
    cudaDeviceReset();
    cudaGetLastError();
    if (cudaSetDevice(g_device) != cudaSuccess) {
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

}

bool gpu_eth_init(int device, GpuInfo& info, std::string& error)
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
    g_device = device;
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

void gpu_eth_shutdown(bool sweep_video_memory)
{
    cudaDeviceSynchronize();
    release_buffer(g_points, g_points_bytes);
    release_buffer(g_steps, g_steps_bytes);
    release_buffer(g_entropy, g_entropy_bytes);
    release_buffer(g_table, g_table_bytes);
    release_buffer(g_words, g_words_bytes);
    release_buffer(g_hits, g_hits_bytes);
    g_points = nullptr;
    g_steps = nullptr;
    g_entropy = nullptr;
    g_table = nullptr;
    g_words = nullptr;
    g_hits = nullptr;
    g_points_bytes = 0;
    g_steps_bytes = 0;
    g_entropy_bytes = 0;
    g_table_bytes = 0;
    g_words_bytes = 0;
    g_hits_bytes = 0;
    if (g_mnemonic_used && sweep_video_memory) {
        scrub_device_memory();
    }
    g_mnemonic_used = false;
    cudaGetLastError();
}

bool gpu_eth_key_prepare(uint32_t thread_count, std::string& error)
{
    if (thread_count == 0) {
        error = "invalid thread count";
        return false;
    }
    const std::vector<uint32_t>& multiples = eth_multiples_table();
    cudaError_t status = cudaMemcpyToSymbol(c_multiples, multiples.data(), multiples.size() * sizeof(uint32_t));
    if (status != cudaSuccess) {
        error = describe("cannot upload the multiples table", status);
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

bool gpu_eth_key_load(uint32_t first_thread, uint32_t count, const uint32_t* points, std::string& error)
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

bool gpu_eth_key_run(uint32_t thread_count, uint32_t batches, const EthTarget& target, std::vector<uint32_t>& steps, std::string& error)
{
    const dim3 block(kKeyBlock);
    const dim3 grid((thread_count + kKeyBlock - 1) / kKeyBlock);
    eth_key_kernel<<<grid, block>>>(g_points, g_steps, thread_count, batches, target);
    return finish_key_run(thread_count, steps, error);
}

bool gpu_tron_key_run(uint32_t thread_count, uint32_t batches, const TronTarget& target, std::vector<uint32_t>& steps, std::string& error)
{
    if (!upload_tron_target(target, error)) {
        return false;
    }
    const dim3 block(kKeyBlock);
    const dim3 grid((thread_count + kKeyBlock - 1) / kKeyBlock);
    tron_key_kernel<<<grid, block>>>(g_points, g_steps, thread_count, batches);
    return finish_key_run(thread_count, steps, error);
}

bool gpu_eth_mnemonic_prepare(uint32_t max_candidates, uint32_t entropy_len, std::string& error)
{
    if (max_candidates == 0 || (entropy_len != 16 && entropy_len != 32)) {
        error = "invalid mnemonic batch configuration";
        return false;
    }
    g_mnemonic_used = true;
    g_entropy_bytes = static_cast<size_t>(max_candidates) * entropy_len;
    cudaError_t status = cudaMalloc(reinterpret_cast<void**>(&g_entropy), g_entropy_bytes);
    if (status != cudaSuccess) {
        error = describe("cannot allocate device memory", status);
        return false;
    }
    g_table_bytes = static_cast<size_t>(kBaseTableSize) * sizeof(Aff);
    status = cudaMalloc(reinterpret_cast<void**>(&g_table), g_table_bytes);
    if (status != cudaSuccess) {
        error = describe("cannot allocate device memory", status);
        return false;
    }
    g_words_bytes = static_cast<size_t>(kWordCount) * kWordSlot;
    status = cudaMalloc(reinterpret_cast<void**>(&g_words), g_words_bytes);
    if (status != cudaSuccess) {
        error = describe("cannot allocate device memory", status);
        return false;
    }
    g_hits_bytes = sizeof(MnemonicHits);
    status = cudaMalloc(reinterpret_cast<void**>(&g_hits), g_hits_bytes);
    if (status != cudaSuccess) {
        error = describe("cannot allocate device memory", status);
        return false;
    }
    status = cudaMemcpy(g_table, secp256k1_base_table(), g_table_bytes, cudaMemcpyHostToDevice);
    if (status != cudaSuccess) {
        error = describe("cannot upload the base point table", status);
        return false;
    }
    const std::vector<char>& words = bip39_flat_words();
    status = cudaMemcpy(g_words, words.data(), words.size(), cudaMemcpyHostToDevice);
    if (status != cudaSuccess) {
        error = describe("cannot upload the word list", status);
        return false;
    }
    return true;
}

bool gpu_eth_mnemonic_run(const uint8_t* entropy, uint32_t count, const EthMnemonicParams& params, std::vector<uint32_t>& hits,
                          uint32_t& total_hits, std::string& error)
{
    size_t bytes = 0;
    if (!load_mnemonic_batch(entropy, count, params.entropy_len, bytes, error)) {
        return false;
    }
    const dim3 block(kMnemonicBlock);
    const dim3 grid((count + kMnemonicBlock - 1) / kMnemonicBlock);
    eth_mnemonic_kernel<<<grid, block>>>(g_entropy, count, params, g_words, g_table, g_hits);
    return finish_mnemonic_run(bytes, hits, total_hits, error);
}

bool gpu_tron_mnemonic_run(const uint8_t* entropy, uint32_t count, const EthMnemonicParams& params, const TronTarget& target,
                           std::vector<uint32_t>& hits, uint32_t& total_hits, std::string& error)
{
    size_t bytes = 0;
    if (!upload_tron_target(target, error) || !load_mnemonic_batch(entropy, count, params.entropy_len, bytes, error)) {
        return false;
    }
    const dim3 block(kMnemonicBlock);
    const dim3 grid((count + kMnemonicBlock - 1) / kMnemonicBlock);
    tron_mnemonic_kernel<<<grid, block>>>(g_entropy, count, params, g_words, g_table, g_hits);
    return finish_mnemonic_run(bytes, hits, total_hits, error);
}

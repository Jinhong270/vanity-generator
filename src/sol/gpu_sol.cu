#include "gpu_sol.h"

#include <cuda_runtime.h>

#include <cstdio>

#include "../common/cuda_backend.h"
#include "sol_search.h"

namespace {

constexpr uint32_t kBlock = 128;
__constant__ SolTarget c_sol_target;

uint8_t* g_seeds = nullptr;
uint8_t* g_matches = nullptr;
uint32_t* g_table = nullptr;
Bip39Params* g_params = nullptr;
char* g_words = nullptr;
size_t g_seed_bytes = 0;

__global__ void __launch_bounds__(kBlock)
sol_kernel(const uint8_t* __restrict__ seeds, const uint32_t* __restrict__ table, uint8_t* __restrict__ matches, uint32_t count)
{
    const size_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < count) {
        matches[i] = sol_match_seed(seeds + 32 * i, table, &c_sol_target);
    }
}

__global__ void __launch_bounds__(kBlock)
sol_mnemonic_kernel(const uint8_t* __restrict__ entropy, const uint32_t* __restrict__ table, uint8_t* __restrict__ matches,
                    uint32_t count, const Bip39Params* __restrict__ params, const char* __restrict__ words)
{
    const size_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < count) {
        matches[i] = sol_match_mnemonic(entropy + i * params->entropy_len, table, &c_sol_target, params, words);
    }
}

bool check(cudaError_t status, const char* operation, std::string& error)
{
    if (status == cudaSuccess) {
        return true;
    }
    error = std::string("CUDA ") + operation + " failed: " + cudaGetErrorString(status);
    return false;
}

}

bool gpu_sol_prepare(uint32_t count, const std::vector<uint32_t>& table, bool mnemonic, std::string& error)
{
    if (g_seeds || g_params || !count || table.size() != kSolTableWords) {
        error = "invalid Solana batch configuration";
        return false;
    }
    g_seed_bytes = static_cast<size_t>(count) * 32;
    const size_t table_bytes = table.size() * sizeof(uint32_t);
    if (mnemonic) {
        const auto& words = bip39_flat_words();
        if (!check(cudaMalloc(&g_params, sizeof(Bip39Params)), "parameter allocation", error) ||
            !check(cudaMalloc(&g_words, words.size()), "word list allocation", error) ||
            !check(cudaMemcpy(g_words, words.data(), words.size(), cudaMemcpyHostToDevice), "word list upload", error)) {
            return false;
        }
    }
    return check(cudaMalloc(&g_seeds, g_seed_bytes), "seed allocation", error) &&
           check(cudaMalloc(&g_matches, count), "result allocation", error) &&
           check(cudaMalloc(&g_table, table_bytes), "table allocation", error) &&
           check(cudaMemcpy(g_table, table.data(), table_bytes, cudaMemcpyHostToDevice), "table upload", error);
}

bool gpu_sol_run(const uint8_t* seeds, uint32_t count, const SolTarget& target, std::vector<uint8_t>& matches,
                 std::string& error, const Bip39Params* params)
{
    if (!seeds || !count || count > g_seed_bytes / 32 || !g_table || !valid_sol_params(params, g_params != nullptr)) {
        error = "invalid Solana batch";
        return false;
    }
    const size_t bytes = static_cast<size_t>(count) * (params ? params->entropy_len : 32);
    matches.resize(count);
    if (!check(cudaMemcpyToSymbol(c_sol_target, &target, sizeof(target)), "pattern upload", error)) {
        return false;
    }
    cudaError_t status = cudaMemcpy(g_seeds, seeds, bytes, cudaMemcpyHostToDevice);
    if (status == cudaSuccess && params) {
        status = cudaMemcpy(g_params, params, sizeof(*params), cudaMemcpyHostToDevice);
    }
    if (status == cudaSuccess) {
        const uint32_t grid = 1 + (count - 1) / kBlock;
        if (params) {
            sol_mnemonic_kernel<<<grid, kBlock>>>(g_seeds, g_table, g_matches, count, g_params, g_words);
        } else {
            sol_kernel<<<grid, kBlock>>>(g_seeds, g_table, g_matches, count);
        }
        status = cudaGetLastError();
    }
    const cudaError_t wiped = cudaMemset(g_seeds, 0, bytes);
    const cudaError_t params_wiped = params ? cudaMemset(g_params, 0, sizeof(*params)) : cudaSuccess;
    return check(status, "Solana batch", error) && check(wiped, "seed wipe", error) && check(params_wiped, "parameter wipe", error) &&
           check(cudaMemcpy(matches.data(), g_matches, count, cudaMemcpyDeviceToHost), "result read", error);
}

void gpu_sol_shutdown(bool sweep_video_memory)
{
    const bool sweep = g_seeds && sweep_video_memory;
    const cudaError_t wiped = g_seeds ? cudaMemset(g_seeds, 0, g_seed_bytes) : cudaSuccess;
    const cudaError_t params_wiped = g_params ? cudaMemset(g_params, 0, sizeof(*g_params)) : cudaSuccess;
    if (cudaDeviceSynchronize() != cudaSuccess || wiped != cudaSuccess || params_wiped != cudaSuccess) {
        std::fputs("warning: CUDA could not confirm that all Solana secret buffers were cleared\n", stderr);
    }
    cudaFree(g_seeds);
    cudaFree(g_params);
    cudaFree(g_words);
    cudaFree(g_matches);
    cudaFree(g_table);
    if (sweep) {
        cuda_scrub_device_memory();
    }
    g_seeds = nullptr;
    g_params = nullptr;
    g_words = nullptr;
    g_matches = nullptr;
    g_table = nullptr;
    g_seed_bytes = 0;
    cudaGetLastError();
}

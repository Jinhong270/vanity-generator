#include "gpu_ed25519.h"

#include <cuda_runtime.h>

#include <cstdio>

#include "cuda_backend.h"
#include "../sol/sol_search.h"

namespace {

constexpr uint32_t kBlock = 128;
__constant__ SolTarget c_sol_target;
__constant__ TonTarget c_ton_target;

GpuTask g_task = GpuTask::SolKey;
uint32_t g_capacity = 0;

uint8_t* g_seeds = nullptr;
uint8_t* g_matches = nullptr;
uint32_t* g_table = nullptr;
MnemonicParams* g_params = nullptr;
TonSeedState* g_states = nullptr;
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
                    uint32_t count, const MnemonicParams* __restrict__ params, const char* __restrict__ words)
{
    const size_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < count) {
        matches[i] = sol_match_mnemonic(entropy + i * params->entropy_len, table, &c_sol_target, params, words);
    }
}

__global__ void __launch_bounds__(kBlock)
ton_kernel(const uint8_t* __restrict__ seeds, const uint32_t* __restrict__ table, uint8_t* __restrict__ matches, uint32_t count)
{
    const size_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < count) {
        matches[i] = ton_match_seed(seeds + 32 * i, table, &c_ton_target);
    }
}

__global__ void __launch_bounds__(kBlock)
ton_mnemonic_kernel(const uint8_t* __restrict__ entropy, const uint32_t* __restrict__ table, uint8_t* __restrict__ matches,
                    uint32_t count, const MnemonicParams* __restrict__ params, const char* __restrict__ words, uint32_t stage,
                    TonSeedState* __restrict__ states)
{
    const size_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < count) {
        matches[i] = ton_match_mnemonic(entropy, table, &c_ton_target, params, words, stage, states, i);
    }
}

__global__ void __launch_bounds__(kBlock)
ton_seed_kernel(TonSeedState* states, uint32_t count, uint32_t rounds)
{
    const size_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < count) {
        ton_seed_advance(states + i, rounds);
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

bool gpu_ed25519_prepare(uint32_t count, const std::vector<uint32_t>& table, GpuTask task, std::string& error)
{
    if (!ed25519_task(task) || g_seeds || g_params || !count || table.size() != kEd25519TableWords) {
        error = "invalid Ed25519 batch configuration";
        return false;
    }
    g_task = task;
    g_capacity = count;
    g_seed_bytes = static_cast<size_t>(count) * (task == GpuTask::TonMnemonic ? kTonNativeBytes : 32);
    const size_t table_bytes = table.size() * sizeof(uint32_t);
    if (task == GpuTask::SolMnemonic || task == GpuTask::TonMnemonic) {
        const auto& words = bip39_flat_words();
        if (!check(cudaMalloc(&g_params, sizeof(MnemonicParams)), "parameter allocation", error) ||
            !check(cudaMalloc(&g_words, words.size()), "word list allocation", error) ||
            !check(cudaMemcpy(g_words, words.data(), words.size(), cudaMemcpyHostToDevice), "word list upload", error)) {
            return false;
        }
    }
    if (task == GpuTask::TonMnemonic &&
        !check(cudaMalloc(&g_states, kTonMaxSeeds * sizeof(TonSeedState)), "TON seed state allocation", error)) {
        return false;
    }
    return check(cudaMalloc(&g_seeds, g_seed_bytes), "seed allocation", error) &&
           check(cudaMalloc(&g_matches, count), "result allocation", error) &&
           check(cudaMalloc(&g_table, table_bytes), "table allocation", error) &&
           check(cudaMemcpy(g_table, table.data(), table_bytes, cudaMemcpyHostToDevice), "table upload", error);
}

bool gpu_ed25519_run(const uint8_t* seeds, uint32_t count, const SolTarget* sol, const TonTarget* ton,
                     std::vector<uint8_t>& matches, std::string& error, const MnemonicParams* params, uint32_t stage,
                     const StopCheck& stop)
{
    const bool is_ton = g_task == GpuTask::TonKey || g_task == GpuTask::TonMnemonic;
    const bool derive = ton_seed_batch(g_task, params, stage);
    if (!seeds || !count || count > g_capacity || !g_table || !valid_ed25519_params(g_task, params, stage) ||
        (derive && count > kTonMaxSeeds) || (is_ton ? !ton || sol : !sol || ton)) {
        error = "invalid Ed25519 batch";
        return false;
    }
    const size_t bytes = static_cast<size_t>(count) * (params ? params->entropy_len : 32);
    matches.resize(count);
    const auto uploaded = ton ? cudaMemcpyToSymbol(c_ton_target, ton, sizeof(*ton))
                              : cudaMemcpyToSymbol(c_sol_target, sol, sizeof(*sol));
    if (!check(uploaded, "pattern upload", error)) {
        return false;
    }
    cudaError_t status = cudaMemcpy(g_seeds, seeds, bytes, cudaMemcpyHostToDevice);
    if (status == cudaSuccess && params) {
        status = cudaMemcpy(g_params, params, sizeof(*params), cudaMemcpyHostToDevice);
    }
    const uint32_t grid = 1 + (count - 1) / kBlock;
    if (status == cudaSuccess) {
        if (ton && params) {
            ton_mnemonic_kernel<<<grid, kBlock>>>(g_seeds, g_table, g_matches, count, g_params, g_words, stage, g_states);
        } else if (ton) {
            ton_kernel<<<grid, kBlock>>>(g_seeds, g_table, g_matches, count);
        } else if (params) {
            sol_mnemonic_kernel<<<grid, kBlock>>>(g_seeds, g_table, g_matches, count, g_params, g_words);
        } else {
            sol_kernel<<<grid, kBlock>>>(g_seeds, g_table, g_matches, count);
        }
        status = cudaGetLastError();
    }
    if (status == cudaSuccess && derive) {
        bool cancelled = false;
        const auto advance = [&](uint32_t rounds) {
            ton_seed_kernel<<<grid, kBlock>>>(g_states, count, rounds);
            status = cudaGetLastError();
            if (status == cudaSuccess && stop) {
                status = cudaDeviceSynchronize();
            }
            return status == cudaSuccess;
        };
        if (ton_seed_rounds(stop, advance, cancelled) && !cancelled) {
            ton_mnemonic_kernel<<<grid, kBlock>>>(g_seeds, g_table, g_matches, count, g_params, g_words, kTonFinish, g_states);
            status = cudaGetLastError();
        }
    }
    const cudaError_t wiped = cudaMemset(g_seeds, 0, bytes);
    const cudaError_t params_wiped = params ? cudaMemset(g_params, 0, sizeof(*params)) : cudaSuccess;
    const cudaError_t states_wiped = derive ? cudaMemset(g_states, 0, count * sizeof(TonSeedState)) : cudaSuccess;
    return check(status, "Ed25519 batch", error) && check(states_wiped, "TON seed state wipe", error) &&
           check(wiped, "seed wipe", error) && check(params_wiped, "parameter wipe", error) &&
           check(cudaMemcpy(matches.data(), g_matches, count, cudaMemcpyDeviceToHost), "result read", error);
}

void gpu_ed25519_shutdown(bool sweep_video_memory)
{
    const bool sweep = g_seeds && sweep_video_memory;
    const cudaError_t wiped = g_seeds ? cudaMemset(g_seeds, 0, g_seed_bytes) : cudaSuccess;
    const cudaError_t params_wiped = g_params ? cudaMemset(g_params, 0, sizeof(*g_params)) : cudaSuccess;
    const auto states_wiped = g_states ? cudaMemset(g_states, 0, kTonMaxSeeds * sizeof(TonSeedState)) : cudaSuccess;
    if (cudaDeviceSynchronize() != cudaSuccess || wiped != cudaSuccess || params_wiped != cudaSuccess || states_wiped != cudaSuccess) {
        std::fputs("warning: CUDA could not confirm that all Ed25519 secret buffers were cleared\n", stderr);
    }
    cudaFree(g_states);
    cudaFree(g_seeds);
    cudaFree(g_params);
    cudaFree(g_words);
    cudaFree(g_matches);
    cudaFree(g_table);
    if (sweep) {
        cuda_scrub_device_memory();
    }
    g_states = nullptr;
    g_seeds = nullptr;
    g_params = nullptr;
    g_words = nullptr;
    g_matches = nullptr;
    g_table = nullptr;
    g_seed_bytes = 0;
    g_capacity = 0;
    cudaGetLastError();
}

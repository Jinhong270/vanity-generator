#include "opencl_backend.h"
#include "opencl_program.h"

#include <algorithm>
#include <array>
#include <cstdio>

#include "../eth/eth_host.h"
#include "../gpg/gpu.h"
#include "../onion/onion_host.h"
#include "../common/gpu_ed25519.h"
#include "../sol/sol_search.h"
#include "../ton/ton_search.h"
#include "../tron/tron_search.h"

namespace {

constexpr size_t kPointBytes = 16 * sizeof(uint32_t);
constexpr size_t kGroupSize = 128;

constexpr size_t padded_size(size_t count)
{
    return ((count + kGroupSize - 1) / kGroupSize) * kGroupSize;
}

static_assert(sizeof(TonTarget) == 424 && sizeof(MnemonicParams) == 392 && sizeof(TonSeedState) == 256);
static_assert(sizeof(Aff) == kPointBytes);
static_assert(sizeof(Sha1Target) == 40 && sizeof(EthTarget) == 56 && sizeof(TronTarget) == 1560);
static_assert(sizeof(OnionTarget) == 72 && sizeof(EthMnemonicParams) == 448);

struct Buffer {
    cl_mem mem = nullptr;
    size_t bytes = 0;
};

class OpenClBackend final : public GpuBackend {
public:
    explicit OpenClBackend(GpuTask task) : task_(task) {}

    ~OpenClBackend() override
    {
        const std::array buffers{&input_, &results_, &target_, &table_, &words_, &params_, &states_};
        if (queue_) {
            bool cleared = true;
            for (Buffer* buffer : buffers) {
                if (buffer->mem && zero(*buffer, 0, buffer->bytes) != CL_SUCCESS) {
                    cleared = false;
                }
            }
            if (api_.clFinish(queue_) != CL_SUCCESS || !cleared) {
                std::fputs("warning: OpenCL could not confirm that all device buffers were cleared\n", stderr);
            }
        }
        for (Buffer* buffer : buffers) {
            if (buffer->mem) {
                api_.clReleaseMemObject(buffer->mem);
            }
        }
        if (advance_) {
            api_.clReleaseKernel(advance_);
        }
        if (kernel_) {
            api_.clReleaseKernel(kernel_);
        }
        if (queue_) {
            api_.clReleaseCommandQueue(queue_);
        }
        if (context_) {
            api_.clReleaseContext(context_);
        }
    }

    bool init(const OpenClDevice& device, std::string& error)
    {
        info = device.info;
        const cl_context_properties properties[] = {CL_CONTEXT_PLATFORM, reinterpret_cast<cl_context_properties>(device.platform), 0};
        cl_int status = CL_SUCCESS;
        context_ = api_.clCreateContext(properties, 1, &device.id, nullptr, nullptr, &status);
        if (!cl_check(status, "context creation", error)) {
            return false;
        }
        queue_ = api_.clCreateCommandQueue(context_, device.id, 0, &status);
        if (!cl_check(status, "command queue creation", error)) {
            return false;
        }
        std::fprintf(stderr, "OpenCL: building the search kernel for %s ...\n", info.name.c_str());
        kernel_ = build_search_kernel(context_, device.id, task_, advance_, error);
        if (!kernel_) {
            return false;
        }
        if (task_ == GpuTask::Gpg) {
            return allocate(input_, kGpuMaxKeys * kKeyWordCount * sizeof(uint32_t), error) &&
                   allocate(target_, sizeof(Sha1Target), error) &&
                   allocate(results_, (1 + 2 * kOpenClMaxHits) * sizeof(uint32_t), error);
        }
        return true;
    }

    bool run_gpg(const std::vector<uint32_t>& keys, uint32_t count, uint32_t first, uint64_t span, const Sha1Target& target,
                 std::vector<GpuHit>& hits, uint32_t& total, std::string& error) override
    {
        const size_t words = static_cast<size_t>(count) * kKeyWordCount;
        if (!count || count > kGpuMaxKeys || keys.size() < words || !span) {
            error = "invalid OpenPGP key batch";
            return false;
        }
        std::array<uint32_t, 1 + 2 * kOpenClMaxHits> out{};
        const size_t grid[] = {padded_size((span + 31) / 32), count};
        if (!write(input_, keys.data(), words * sizeof(uint32_t), error) || !write(target_, &target, sizeof(target), error) ||
            !reset_counter(error) || !launch(grid, error, input_.mem, first, span, target_.mem, results_.mem) ||
            !read(out.data(), sizeof(out), error)) {
            return false;
        }
        total = out[0];
        hits.resize(std::min(total, kOpenClMaxHits));
        for (size_t i = 0; i < hits.size(); ++i) {
            hits[i] = {out[1 + 2 * i], out[2 + 2 * i]};
        }
        return true;
    }

    bool prepare_keys(uint32_t count, std::string& error) override
    {
        if (!count) {
            error = "invalid thread count";
            return false;
        }
        const auto& table = task_ == GpuTask::Onion ? onion_step_table() : eth_multiples_table();
        const size_t size = task_ == GpuTask::Onion ? sizeof(OnionTarget) : task_ == GpuTask::TronKey ? sizeof(TronTarget) : sizeof(EthTarget);
        return allocate(input_, count * kPointBytes, error) && allocate(results_, count * sizeof(uint32_t), error) &&
               allocate(target_, size, error) && upload_table(table_, table.data(), table.size() * sizeof(uint32_t), error) &&
               cl_check(zero(results_, 0, results_.bytes), "initial state reset", error);
    }

    bool load_keys(uint32_t first, uint32_t count, const uint32_t* points, std::string& error) override
    {
        return write(input_, points, count * kPointBytes, error, first * kPointBytes) &&
               cl_check(zero(results_, first * sizeof(uint32_t), count * sizeof(uint32_t)), "search state reset", error);
    }

    bool run_keys(uint32_t count, uint32_t batches, const EthTarget& target, std::vector<uint32_t>& steps, std::string& error) override
    {
        return key_batch(count, batches, target, steps, error);
    }

    bool run_keys(uint32_t count, uint32_t batches, const TronTarget& target, std::vector<uint32_t>& steps, std::string& error) override
    {
        return key_batch(count, batches, target, steps, error);
    }

    bool run_keys(uint32_t count, uint32_t batches, const OnionTarget& target, std::vector<uint32_t>& steps, std::string& error) override
    {
        return key_batch(count, batches, target, steps, error);
    }

    bool prepare_ed25519(uint32_t count, const std::vector<uint32_t>& table, std::string& error) override
    {
        if (!ed25519_task(task_) || input_.mem || params_.mem || !count || table.size() != kEd25519TableWords) {
            error = "invalid Ed25519 batch configuration";
            return false;
        }
        if (task_ == GpuTask::SolMnemonic || task_ == GpuTask::TonMnemonic) {
            const auto& words = bip39_flat_words();
            if (!allocate(params_, sizeof(MnemonicParams), error) || !upload_table(words_, words.data(), words.size(), error)) {
                return false;
            }
        }
        if (task_ == GpuTask::TonMnemonic && !allocate(states_, kTonMaxSeeds * sizeof(TonSeedState), error)) {
            return false;
        }
        const bool ton = task_ == GpuTask::TonKey || task_ == GpuTask::TonMnemonic;
        const size_t stride = task_ == GpuTask::TonMnemonic ? kTonNativeBytes : 32;
        return allocate(input_, count * stride, error) && allocate(results_, count, error) &&
               allocate(target_, ton ? sizeof(TonTarget) : sizeof(SolTarget), error) &&
               upload_table(table_, table.data(), table.size() * sizeof(uint32_t), error);
    }

    bool run_sol(const uint8_t* seeds, uint32_t count, const SolTarget& target,
                 std::vector<uint8_t>& matches, std::string& error, const MnemonicParams* params) override
    {
        return ed25519_batch(seeds, count, &target, sizeof(target), matches, error, params, kTonMatch);
    }

    bool run_ton(const uint8_t* seeds, uint32_t count, const TonTarget& target, std::vector<uint8_t>& matches,
                 std::string& error, const MnemonicParams* params, uint32_t stage, const StopCheck& stop) override
    {
        return ed25519_batch(seeds, count, &target, sizeof(target), matches, error, params, stage, stop);
    }

    bool prepare_mnemonic(uint32_t count, uint32_t entropy_len, std::string& error) override
    {
        if (!count || (entropy_len != 16 && entropy_len != 32)) {
            error = "invalid mnemonic batch configuration";
            return false;
        }
        const auto& words = bip39_flat_words();
        return allocate(input_, static_cast<size_t>(count) * entropy_len, error) &&
               allocate(params_, sizeof(EthMnemonicParams), error) &&
               allocate(results_, (1 + kOpenClMaxHits) * sizeof(uint32_t), error) &&
               (task_ != GpuTask::TronMnemonic || allocate(target_, sizeof(TronTarget), error)) &&
               upload_table(table_, secp256k1_base_table(), kBaseTableSize * sizeof(Aff), error) &&
               upload_table(words_, words.data(), words.size(), error);
    }

    bool run_mnemonic(const uint8_t* entropy, uint32_t count, const EthMnemonicParams& params, const TronTarget* tron,
                      std::vector<uint32_t>& hits, uint32_t& total, std::string& error) override
    {
        const size_t bytes = static_cast<size_t>(count) * params.entropy_len;
        if (!count || bytes > input_.bytes || (params.entropy_len != 16 && params.entropy_len != 32) ||
            params.salt_blocks > kEthMaxSaltBlocks || (tron != nullptr) != (task_ == GpuTask::TronMnemonic)) {
            error = "invalid mnemonic batch";
            return false;
        }
        const size_t grid[] = {padded_size(count)};
        std::array<uint32_t, 1 + kOpenClMaxHits> out{};
        const bool ready = reset_counter(error) && (!tron || write(target_, tron, sizeof(*tron), error)) &&
                           write(input_, entropy, bytes, error) && write(params_, &params, sizeof(params), error);
        const bool ran = ready && (tron ? launch(grid, error, input_.mem, params_.mem, words_.mem, table_.mem, results_.mem, count, target_.mem)
                                        : launch(grid, error, input_.mem, params_.mem, words_.mem, table_.mem, results_.mem, count));
        const cl_int entropy_status = zero(input_, 0, bytes);
        const cl_int params_status = zero(params_, 0, params_.bytes);
        if (!ran || !cl_check(entropy_status, "entropy wipe", error) || !cl_check(params_status, "parameter wipe", error) ||
            !read(out.data(), sizeof(out), error)) {
            return false;
        }
        total = out[0];
        hits.assign(out.begin() + 1, out.begin() + 1 + std::min(total, kOpenClMaxHits));
        return true;
    }

private:
    const OpenClApi& api_ = opencl_api();
    GpuTask task_;
    cl_context context_ = nullptr;
    cl_command_queue queue_ = nullptr;
    cl_kernel kernel_ = nullptr;
    cl_kernel advance_ = nullptr;
    Buffer input_, results_, target_, table_, words_, params_, states_;

    bool allocate(Buffer& buffer, size_t bytes, std::string& error)
    {
        cl_int status = CL_SUCCESS;
        buffer.mem = api_.clCreateBuffer(context_, CL_MEM_READ_WRITE, bytes, nullptr, &status);
        buffer.bytes = bytes;
        return cl_check(status, "buffer allocation", error);
    }

    bool upload_table(Buffer& buffer, const void* source, size_t bytes, std::string& error)
    {
        return allocate(buffer, bytes, error) && write(buffer, source, bytes, error);
    }

    bool write(const Buffer& buffer, const void* data, size_t bytes, std::string& error, size_t offset = 0)
    {
        return cl_check(api_.clEnqueueWriteBuffer(queue_, buffer.mem, CL_TRUE, offset, bytes, data, 0, nullptr, nullptr),
                        "buffer upload", error);
    }

    bool read(void* data, size_t bytes, std::string& error)
    {
        return cl_check(api_.clEnqueueReadBuffer(queue_, results_.mem, CL_TRUE, 0, bytes, data, 0, nullptr, nullptr),
                        "result read", error);
    }

    cl_int zero(const Buffer& buffer, size_t offset, size_t bytes)
    {
        const uint8_t value = 0;
        return api_.clEnqueueFillBuffer(queue_, buffer.mem, &value, sizeof(value), offset, bytes, 0, nullptr, nullptr);
    }

    bool reset_counter(std::string& error)
    {
        return cl_check(zero(results_, 0, sizeof(uint32_t)), "counter reset", error);
    }

    template <size_t N, typename... Args>
    bool launch(const size_t (&grid)[N], std::string& error, const Args&... args)
    {
        return launch_kernel(kernel_, grid, error, args...);
    }

    template <size_t N, typename... Args>
    bool launch_kernel(cl_kernel kernel, const size_t (&grid)[N], std::string& error, const Args&... args)
    {
        cl_uint index = 0;
        if (!(cl_check(api_.clSetKernelArg(kernel, index++, sizeof(args), &args), "kernel argument", error) && ...)) {
            return false;
        }
        const size_t local[] = {kernel == advance_ ? 32u : kGroupSize, 1u};
        const bool aligned = info.nvidia && grid[0] % local[0] == 0;
        cl_int status = api_.clEnqueueNDRangeKernel(queue_, kernel, N, nullptr, grid, aligned ? local : nullptr, 0, nullptr, nullptr);
        if (aligned && (status == CL_INVALID_WORK_GROUP_SIZE || status == CL_INVALID_WORK_ITEM_SIZE || status == CL_OUT_OF_RESOURCES)) {
            status = api_.clEnqueueNDRangeKernel(queue_, kernel, N, nullptr, grid, nullptr, 0, nullptr, nullptr);
        }
        return cl_check(status, "kernel launch", error);
    }

    bool ed25519_batch(const uint8_t* seeds, uint32_t count, const void* target, size_t target_size,
                       std::vector<uint8_t>& matches, std::string& error, const MnemonicParams* params, uint32_t stage,
                       const StopCheck& stop = {})
    {
        const size_t bytes = static_cast<size_t>(count) * (params ? params->entropy_len : 32);
        const bool derive = ton_seed_batch(task_, params, stage);
        if (!valid_ed25519_params(task_, params, stage) || target_size != target_.bytes || (derive && count > kTonMaxSeeds) ||
            !seeds || !count || bytes > input_.bytes || count > results_.bytes) {
            error = "invalid Ed25519 batch";
            return false;
        }
        matches.resize(count);
        const size_t grid[] = {padded_size(count)};
        const bool ready = write(target_, target, target_size, error) && write(input_, seeds, bytes, error) &&
                           (!params || write(params_, params, sizeof(*params), error));
        bool ran = false;
        if (ready) {
            if (task_ == GpuTask::TonMnemonic) {
                const auto ton_stage = [&](uint32_t current) {
                    return launch(grid, error, input_.mem, table_.mem, target_.mem, results_.mem, params_.mem, words_.mem,
                                  current, states_.mem, count);
                };
                ran = ton_stage(stage);
                if (ran && derive) {
                    bool cancelled = false;
                    const auto advance = [&](uint32_t rounds) {
                        return launch_kernel(advance_, grid, error, states_.mem, rounds, count) &&
                               (!stop || cl_check(api_.clFinish(queue_), "TON seed step", error));
                    };
                    ran = ton_seed_rounds(stop, advance, cancelled) && (cancelled || ton_stage(kTonFinish));
                }
            } else if (params) {
                ran = launch(grid, error, input_.mem, table_.mem, target_.mem, results_.mem, params_.mem, words_.mem, count);
            } else {
                ran = launch(grid, error, input_.mem, table_.mem, target_.mem, results_.mem, count);
            }
        }
        const cl_int input_status = zero(input_, 0, bytes);
        const cl_int params_status = params ? zero(params_, 0, params_.bytes) : CL_SUCCESS;
        const cl_int states_status = derive ? zero(states_, 0, count * sizeof(TonSeedState)) : CL_SUCCESS;
        return ran && cl_check(states_status, "TON seed state wipe", error) && cl_check(input_status, "seed wipe", error) &&
               cl_check(params_status, "parameter wipe", error) &&
               read(matches.data(), count, error);
    }

    template <typename Target>
    bool key_batch(uint32_t count, uint32_t batches, const Target& target, std::vector<uint32_t>& steps, std::string& error)
    {
        if (!count || !batches || count * kPointBytes > input_.bytes || sizeof(target) != target_.bytes) {
            error = "invalid key batch";
            return false;
        }
        const size_t grid[] = {count};
        steps.resize(count);
        return write(target_, &target, sizeof(target), error) &&
               launch(grid, error, input_.mem, results_.mem, table_.mem, target_.mem, batches) &&
               read(steps.data(), steps.size() * sizeof(uint32_t), error);
    }
};

}

std::unique_ptr<GpuBackend> open_opencl(const OpenClDevice& device, GpuTask task, std::string& error)
{
    auto backend = std::make_unique<OpenClBackend>(task);
    if (!backend->init(device, error)) {
        return nullptr;
    }
    return backend;
}

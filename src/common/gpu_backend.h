#pragma once

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <memory>
#include <string>
#include <vector>

#include "gpu_info.h"
#include "gpu_options.h"

struct Sha1Target;
struct GpuHit;
struct EthTarget;
struct EthMnemonicParams;
struct TronTarget;
struct OnionTarget;
struct SolTarget;
struct TonTarget;
struct MnemonicParams;

enum class GpuTask { Gpg, EthKey, TronKey, Onion, EthMnemonic, TronMnemonic, SolKey, SolMnemonic, TonKey, TonMnemonic };

inline bool ed25519_task(GpuTask task)
{
    return task == GpuTask::SolKey || task == GpuTask::SolMnemonic || task == GpuTask::TonKey || task == GpuTask::TonMnemonic;
}

using StopCheck = std::function<bool()>;

class GpuBackend {
public:
    virtual ~GpuBackend() = default;
    GpuInfo info;

    virtual bool run_gpg(const std::vector<uint32_t>& keys, uint32_t count, uint32_t first, uint64_t span, const Sha1Target& target,
                         std::vector<GpuHit>& hits, uint32_t& total, std::string& error) = 0;

    virtual bool prepare_keys(uint32_t count, std::string& error) = 0;
    virtual bool load_keys(uint32_t first, uint32_t count, const uint32_t* points, std::string& error) = 0;
    virtual bool run_keys(uint32_t count, uint32_t batches, const EthTarget& target, std::vector<uint32_t>& steps, std::string& error) = 0;
    virtual bool run_keys(uint32_t count, uint32_t batches, const TronTarget& target, std::vector<uint32_t>& steps, std::string& error) = 0;
    virtual bool run_keys(uint32_t count, uint32_t batches, const OnionTarget& target, std::vector<uint32_t>& steps, std::string& error) = 0;

    virtual bool prepare_ed25519(uint32_t count, const std::vector<uint32_t>& table, std::string& error) = 0;
    virtual bool run_sol(const uint8_t* seeds, uint32_t count, const SolTarget& target,
                         std::vector<uint8_t>& matches, std::string& error, const MnemonicParams* params = nullptr) = 0;

    virtual bool run_ton(const uint8_t* seeds, uint32_t count, const TonTarget& target, std::vector<uint8_t>& matches,
                         std::string& error, const MnemonicParams* params = nullptr, uint32_t stage = 0, const StopCheck& stop = {}) = 0;

    virtual bool prepare_mnemonic(uint32_t count, uint32_t entropy_len, std::string& error) = 0;
    virtual bool run_mnemonic(const uint8_t* entropy, uint32_t count, const EthMnemonicParams& params, const TronTarget* tron,
                              std::vector<uint32_t>& hits, uint32_t& total, std::string& error) = 0;
};

void print_gpu_devices(std::ostream& out);
std::unique_ptr<GpuBackend> open_gpu(const GpuOptions& options, GpuTask task, std::string& error);
std::unique_ptr<GpuBackend> open_checked_gpu(const GpuOptions& options, GpuTask task, bool (*check)(std::string&), std::string& error);

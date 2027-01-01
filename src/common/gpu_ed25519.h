#pragma once

#include "gpu_backend.h"
#include "../ton/ton_search.h"

inline bool valid_ed25519_params(GpuTask task, const MnemonicParams* params, uint32_t stage)
{
    if (task == GpuTask::SolKey || task == GpuTask::TonKey) {
        return params == nullptr && stage == kTonMatch;
    }
    if ((task != GpuTask::SolMnemonic && task != GpuTask::TonMnemonic) ||
        !params || params->block_count > kBip39MaxSaltBlocks) {
        return false;
    }
    if (task == GpuTask::TonMnemonic && params->entropy_len == kTonNativeBytes) {
        return stage == kTonMatch || stage == kTonCheckPhrase || (stage == kTonCheckPassword && params->block_count);
    }
    return stage == kTonMatch && (params->entropy_len == 16 || params->entropy_len == 32) && params->block_count >= 1;
}

inline bool ton_seed_batch(GpuTask task, const MnemonicParams* params, uint32_t stage)
{
    return task == GpuTask::TonMnemonic && params && params->entropy_len == kTonNativeBytes && stage == kTonMatch;
}

template <typename Advance>
bool ton_seed_rounds(const StopCheck& stop, Advance advance, bool& cancelled)
{
    uint32_t remaining = kTonSeedRounds - 1;
    while (remaining) {
        if (stop && stop()) {
            cancelled = true;
            return true;
        }
        const uint32_t rounds = remaining < kTonRoundsPerLaunch ? remaining : static_cast<uint32_t>(kTonRoundsPerLaunch);
        if (!advance(rounds)) {
            return false;
        }
        remaining -= rounds;
    }
    return true;
}

bool gpu_ed25519_prepare(uint32_t count, const std::vector<uint32_t>& table, GpuTask task, std::string& error);
bool gpu_ed25519_run(const uint8_t* seeds, uint32_t count, const SolTarget* sol, const TonTarget* ton,
                     std::vector<uint8_t>& matches, std::string& error, const MnemonicParams* params, uint32_t stage,
                     const StopCheck& stop = {});
void gpu_ed25519_shutdown(bool sweep_video_memory);

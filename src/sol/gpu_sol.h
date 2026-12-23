#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "../common/bip39.h"

struct SolTarget;

inline bool valid_sol_params(const Bip39Params* params, bool mnemonic)
{
    if (!mnemonic) {
        return params == nullptr;
    }
    return params && (params->entropy_len == 16 || params->entropy_len == 32) &&
           params->salt_blocks >= 1 && params->salt_blocks <= kBip39MaxSaltBlocks;
}

bool gpu_sol_prepare(uint32_t count, const std::vector<uint32_t>& table, bool mnemonic, std::string& error);
bool gpu_sol_run(const uint8_t* seeds, uint32_t count, const SolTarget& target, std::vector<uint8_t>& matches,
                 std::string& error, const Bip39Params* params);
void gpu_sol_shutdown(bool sweep_video_memory);

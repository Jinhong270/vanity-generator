#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "eth_search.h"
#include "../common/gpu_info.h"
#include "../tron/tron_search.h"

bool gpu_eth_init(int device, GpuInfo& info, std::string& error);
void gpu_eth_shutdown(bool sweep_video_memory);

bool gpu_eth_key_prepare(uint32_t thread_count, std::string& error);
bool gpu_eth_key_load(uint32_t first_thread, uint32_t count, const uint32_t* points, std::string& error);
bool gpu_eth_key_run(uint32_t thread_count, uint32_t batches, const EthTarget& target, std::vector<uint32_t>& steps, std::string& error);
bool gpu_tron_key_run(uint32_t thread_count, uint32_t batches, const TronTarget& target, std::vector<uint32_t>& steps, std::string& error);

bool gpu_eth_mnemonic_prepare(uint32_t max_candidates, uint32_t entropy_len, std::string& error);
bool gpu_eth_mnemonic_run(const uint8_t* entropy, uint32_t count, const EthMnemonicParams& params, std::vector<uint32_t>& hits,
                          uint32_t& total_hits, std::string& error);
bool gpu_tron_mnemonic_run(const uint8_t* entropy, uint32_t count, const EthMnemonicParams& params, const TronTarget& target,
                           std::vector<uint32_t>& hits, uint32_t& total_hits, std::string& error);

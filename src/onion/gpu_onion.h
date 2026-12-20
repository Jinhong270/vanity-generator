#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "../common/gpu_info.h"
#include "onion_search.h"

bool gpu_onion_init(int device, GpuInfo& info, std::string& error);
bool gpu_onion_prepare(uint32_t thread_count, std::string& error);
bool gpu_onion_load(uint32_t first_thread, uint32_t count, const uint32_t* points, std::string& error);
bool gpu_onion_run(uint32_t thread_count, uint32_t batches, const OnionTarget& target, std::vector<uint32_t>& steps, std::string& error);
void gpu_onion_shutdown();

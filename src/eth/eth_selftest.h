#pragma once

#include <cstdint>
#include <string>

class GpuBackend;

bool eth_cpu_self_test(std::string& error);
bool eth_gpu_key_self_test(GpuBackend& gpu, unsigned threads, std::string& error);
bool eth_gpu_mnemonic_self_test(GpuBackend& gpu, std::string& error);

#pragma once

#include <string>

class GpuBackend;

bool tron_cpu_self_test(std::string& error);
bool tron_gpu_key_self_test(GpuBackend& gpu, unsigned threads, std::string& error);
bool tron_gpu_mnemonic_self_test(GpuBackend& gpu, std::string& error);

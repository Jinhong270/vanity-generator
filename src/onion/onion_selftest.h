#pragma once

#include <string>

class GpuBackend;

bool onion_cpu_self_test(std::string& error);
bool onion_gpu_self_test(GpuBackend& gpu, unsigned threads, std::string& error);

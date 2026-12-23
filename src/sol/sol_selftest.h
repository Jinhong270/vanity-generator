#pragma once

#include <string>

class GpuBackend;

bool sol_self_test(GpuBackend& gpu, std::string& error);
bool sol_mnemonic_self_test(GpuBackend& gpu, std::string& error);

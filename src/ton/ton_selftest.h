#pragma once

#include <string>

class GpuBackend;

bool ton_self_test(GpuBackend& gpu, bool mnemonic, bool native, std::string& error);

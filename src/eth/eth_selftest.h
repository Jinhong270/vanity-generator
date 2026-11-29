#pragma once

#include <cstdint>
#include <string>

bool eth_cpu_self_test(std::string& error);
bool eth_gpu_key_self_test(std::string& error);
bool eth_gpu_mnemonic_self_test(std::string& error);

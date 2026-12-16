#pragma once

#include <string>

bool tron_cpu_self_test(std::string& error);
bool tron_gpu_key_self_test(std::string& error);
bool tron_gpu_mnemonic_self_test(std::string& error);

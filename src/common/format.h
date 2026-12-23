#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "secure.h"

std::string format_duration(double seconds);
std::string to_hex(const uint8_t* data, size_t size, bool lowercase = false);
SecureString to_hex_secret(const uint8_t* data, size_t size, bool lowercase);

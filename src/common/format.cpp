#include "format.h"

#include <cstdio>

std::string format_duration(double seconds)
{
    char buffer[64];
    if (seconds < 60.0) {
        std::snprintf(buffer, sizeof(buffer), "%.1f s", seconds);
    } else if (seconds < 3600.0) {
        std::snprintf(buffer, sizeof(buffer), "%.1f min", seconds / 60.0);
    } else if (seconds < 86400.0) {
        std::snprintf(buffer, sizeof(buffer), "%.1f h", seconds / 3600.0);
    } else {
        std::snprintf(buffer, sizeof(buffer), "%.1f d", seconds / 86400.0);
    }
    return buffer;
}

namespace {

template <typename String>
String encode_hex(const uint8_t* data, size_t size, bool lowercase)
{
    const char* digits = lowercase ? "0123456789abcdef" : "0123456789ABCDEF";
    String out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 15]);
    }
    return out;
}

}

std::string to_hex(const uint8_t* data, size_t size, bool lowercase)
{
    return encode_hex<std::string>(data, size, lowercase);
}

SecureString to_hex_secret(const uint8_t* data, size_t size, bool lowercase)
{
    return encode_hex<SecureString>(data, size, lowercase);
}

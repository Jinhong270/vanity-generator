#pragma once

#include <filesystem>
#include <string>
#include <vector>

bool capture_process(const std::filesystem::path& exe, const std::vector<std::string>& args, const std::filesystem::path& directory,
                     std::string& output, unsigned timeout_ms, bool merge_errors = false, bool (*cancelled)() = nullptr);

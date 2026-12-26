#pragma once

#include <string>
#include <vector>

bool capture_process(const std::wstring& exe, const std::vector<std::string>& args, const std::wstring& directory,
                     std::string& output, unsigned timeout_ms, bool merge_errors = false, bool (*cancelled)() = nullptr);

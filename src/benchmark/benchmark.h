#pragma once

#include <iosfwd>
#include <string>
#include <vector>

void print_benchmark_usage(std::ostream& out);
bool benchmark_requested(const std::vector<std::string>& args);
int benchmark_main(const std::vector<std::string>& args, const std::string& command);

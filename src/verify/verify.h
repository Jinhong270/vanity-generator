#pragma once

#include <iosfwd>
#include <string>
#include <vector>

void print_verify_usage(std::ostream& out);
int verify_main(std::vector<std::string>& args);

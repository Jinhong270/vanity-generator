#pragma once

#include "../common/ed25519_cli.h"

using SolMode = Ed25519Mode;
using SolOptions = Ed25519Options;

bool parse_sol_options(std::vector<std::string>& args, SolOptions& options, std::string& error);
void print_sol_usage(std::ostream& out);

#pragma once

#include "../common/ed25519_cli.h"

struct TonOptions : Ed25519Options {
    TonOptions() { words = 24; }

    bool v5 = true;
    bool bounceable = false;
    bool testnet = false;
    bool native = true;

    const char* wallet() const { return v5 ? "v5r1" : "v4r2"; }
    const char* network() const { return testnet ? "testnet" : "mainnet"; }
    const char* prefix_tag() const { return testnet ? (bounceable ? "kQ" : "0Q") : (bounceable ? "EQ" : "UQ"); }
};

bool parse_ton_options(std::vector<std::string>& args, TonOptions& options, std::string& error);
void print_ton_usage(std::ostream& out);

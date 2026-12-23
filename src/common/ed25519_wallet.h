#pragma once

#include "bip39.h"
#include "ed25519_cli.h"
#include "gpu_backend.h"
#include "session.h"

struct Ed25519Result {
    std::string address;
    std::string details;
    SecureString phrase;
    SecureString private_key;
    SecureString json;

    bool save(Session& session, const Ed25519Options& options, uint32_t index, std::string& error) const;
};

class Ed25519Search {
public:
    virtual ~Ed25519Search() = default;
    int run();

protected:
    Ed25519Search(Ed25519Options& options, GpuTask task) : settings_(options), task_(task) {}
    Ed25519Options& settings_;
    SessionConfig config;
    uint32_t inputs_per_address = 1;

private:
    GpuTask task_;
    virtual bool make_params(MnemonicParams& params, std::string& error) = 0;
    virtual bool self_test(GpuBackend& gpu, std::string& error) const = 0;
    virtual bool match(GpuBackend& gpu, Session& session, uint8_t* entropy, uint32_t& count, const MnemonicParams* params,
                       std::vector<uint8_t>& matches, std::string& error) const = 0;
    virtual bool verify(const uint8_t* entropy, const MnemonicParams* params, Ed25519Result& result, std::string& error) const = 0;
    bool save_matches(Session& session, const uint8_t* entropy, const MnemonicParams* params, const std::vector<uint8_t>& matches,
                      uint32_t count, uint32_t& found, std::string& error) const;
    int search(GpuBackend& gpu, Session& session, const MnemonicParams* params) const;
};

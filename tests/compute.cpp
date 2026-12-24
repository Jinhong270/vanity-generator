#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <functional>
#include <random>

#include "../src/common/base58.h"
#include "../src/common/gpu_info.h"
#include "../src/common/key_lanes.h"
#include "../src/eth/secp256k1.h"
#include "../src/gpg/ed25519.h"
#include "../src/sol/sol_search.h"

namespace {

void check_lanes()
{
    GpuInfo gpu;
    gpu.multiprocessors = 36;
    assert(gpu.search_lanes(16, 1) == 256);
    assert(gpu.search_lanes(1e100, 1) == gpu.key_lanes());
    assert(gpu.search_lanes(1e100, 1, 768) == 36 * 768);
    gpu.opencl = true;
    gpu.nvidia = false;
    assert(gpu.search_lanes(1e100, 1, 768) == 36 * 128);
    assert(gpu.mnemonic_batch(1e100, 4096) == 4096);
    assert(gpu.mnemonic_batch(1, 4096) == 256);
    for (unsigned threads : {1u, 4u}) {
        std::vector<uint32_t> slots(257);
        parallel_lanes(slots.size(), threads, [&](size_t i) { slots[i] = static_cast<uint32_t>(i + 1); });
        for (size_t i = 0; i < slots.size(); ++i) {
            assert(slots[i] == i + 1);
        }
    }
    std::vector<uint32_t> hits{42};
    assert(collect_key_hits({1, 128, 129, 256, 257, 0}, 3, 128, hits) == 12 * 128);
    assert(hits == std::vector<uint32_t>({0, 1, 2, 3, 4}));
    assert(collect_key_hits(std::vector<uint32_t>(8192), 65536, 257, hits) == 8192ull * 65536 * 257);
    assert(hits.empty());
}

void check_arithmetic()
{
    const U256 zero{};
    const U256 one = u256_from_u32(1);
    U256 full;
    std::fill_n(full.v, 8, UINT32_MAX);
    U256 result = full;
    assert(u256_add(&result, result, one) == 1 && u256_equal(result, zero));
    assert(u256_sub(&result, result, one) == 1 && u256_equal(result, full));

    std::array<uint32_t, 16> product, square;
    vg_mul_256(product.data(), full.v, full.v);
    vg_square_256(square.data(), full.v);
    assert(product == square);
    assert(product[0] == 1 && product[8] == UINT32_MAX - 1);
    for (size_t i = 1; i < 8; ++i) {
        assert(product[i] == 0 && product[i + 8] == UINT32_MAX);
    }

    product.fill(UINT32_MAX);
    fe_reduce(&result, product.data());
    const Fe reduced{{977u * 977u - 1, 2 * 977u, 1}};
    assert(u256_equal(result, reduced));
    F25519 field;
    f25519_reduce(&field, product.data());
    f25519_freeze(&field, field);
    const F25519 expected = f25519_from_u32(38u * 38u - 1);
    assert(std::equal(field.v, field.v + 8, expected.v));

    std::mt19937 random(19);
    for (int i = 0; i < 4096; ++i) {
        U256 a, b;
        std::generate_n(a.v, 8, std::ref(random));
        std::generate_n(b.v, 8, std::ref(random));
        const auto carry = u256_add(&result, a, b);
        assert(u256_sub(&result, result, b) == carry && u256_equal(result, a));
        vg_mul_256(product.data(), a.v, a.v);
        vg_square_256(square.data(), a.v);
        assert(product == square);
    }
}

void check_base58(const Ed25519Public& key, size_t position)
{
    F25519 pub;
    std::memcpy(pub.v, key.data(), key.size());
    const auto address = base58::encode(key);
    SolTarget target{};
    auto& row = target.allowed[address.size() - kSolMinLength];
    for (size_t j = 0; j < address.size(); ++j) {
        row[j] = base58::digit_mask(address[j], false);
    }
    assert(sol_match_public(pub, &target));
    row[position % address.size()] ^= base58::kAnyDigit;
    assert(!sol_match_public(pub, &target));
}

void check_ed25519()
{
    const auto table = ed25519_cached_base_table();
    assert(table.size() == kEd25519TableWords);
    std::mt19937_64 random(7);
    bool leading_zero = false;
    for (int i = 0; i < 4096; ++i) {
        Ed25519Seed seed;
        if (i < 256) {
            seed.fill(static_cast<uint8_t>(i));
        } else {
            for (auto& byte : seed) {
                byte = static_cast<uint8_t>(random());
            }
        }
        const auto expected = ed25519_derive_public(seed);
        const auto pub = ed25519_public_key(seed.data(), table.data());
        assert(std::memcmp(expected.data(), pub.v, expected.size()) == 0);
        leading_zero |= expected[0] == 0;
        check_base58(expected, i);
    }
    assert(leading_zero);
    Ed25519Public key{};
    check_base58(key, 0);
    for (size_t i = key.size(); i-- > 0;) {
        for (int byte : {1, 57, 58, 59, 255}) {
            key[i] = static_cast<uint8_t>(byte);
            check_base58(key, i);
        }
    }
}

}

int main()
{
    check_lanes();
    check_arithmetic();
    check_ed25519();
    std::puts("Lane scheduling, arithmetic, Ed25519 and Solana matching tests passed.");
}

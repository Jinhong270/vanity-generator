#pragma once

#include "fe25519.h"
#include "../eth/keccak.h"

constexpr int kOnionLength = 56;
constexpr int kOnionHalf = 128;
constexpr int kOnionBatch = 2 * kOnionHalf + 1;
constexpr int kOnionStepWords = 24;
constexpr int kOnionTableWords = (kOnionHalf + 1) * kOnionStepWords;
constexpr uint32_t kOnionVersion = 3u;

struct OnionTarget {
    uint32_t value[8];
    uint32_t mask[8];
    uint32_t check_value;
    uint32_t check_mask;
};

VG_NOINLINE uint32_t onion_checksum(const uint32_t pub[8])
{
    const uint64_t p0 = (static_cast<uint64_t>(pub[1]) << 32) | pub[0];
    const uint64_t p1 = (static_cast<uint64_t>(pub[3]) << 32) | pub[2];
    const uint64_t p2 = (static_cast<uint64_t>(pub[5]) << 32) | pub[4];
    const uint64_t p3 = (static_cast<uint64_t>(pub[7]) << 32) | pub[6];
    uint64_t s[25];
    VG_UNROLL
    for (int i = 0; i < 25; ++i) {
        s[i] = 0ull;
    }
    s[0] = 0x63206E6F696E6F2Eull;
    s[1] = 0x006D75736B636568ull | (p0 << 56);
    s[2] = (p0 >> 8) | (p1 << 56);
    s[3] = (p1 >> 8) | (p2 << 56);
    s[4] = (p2 >> 8) | (p3 << 56);
    s[5] = (p3 >> 8) | (static_cast<uint64_t>(kOnionVersion) << 56);
    s[6] = 0x06ull;
    s[16] = 0x8000000000000000ull;
    keccak_f1600(s);
    const uint32_t b0 = static_cast<uint32_t>(s[0]) & 0xFFu;
    const uint32_t b1 = static_cast<uint32_t>(s[0] >> 8) & 0xFFu;
    return (b0 << 8) | b1;
}

VG_HOST_DEVICE bool onion_prefilter(const F25519& y, const OnionTarget& target)
{
    uint32_t diff = 0u;
    VG_UNROLL
    for (int i = 0; i < 7; ++i) {
        diff |= (y.v[i] ^ target.value[i]) & target.mask[i];
    }
    diff |= (y.v[7] ^ target.value[7]) & target.mask[7] & 0x7FFFFFFFu;
    return diff == 0u;
}

VG_HOST_DEVICE bool onion_confirm(const F25519& y, const F25519& x, const OnionTarget& target)
{
    F25519 fx;
    f25519_freeze(fx, x);
    uint32_t pub[8];
    VG_UNROLL
    for (int i = 0; i < 7; ++i) {
        pub[i] = y.v[i];
    }
    pub[7] = y.v[7] | ((fx.v[0] & 1u) << 31);
    if (((pub[7] ^ target.value[7]) & target.mask[7] & 0x80000000u) != 0u) {
        return false;
    }
    if (target.check_mask == 0u) {
        return true;
    }
    return ((onion_checksum(pub) ^ target.check_value) & target.check_mask) == 0u;
}

VG_HOST_DEVICE uint32_t onion_key_batch(F25519& px, F25519& py, const uint32_t* table, const OnionTarget& target)
{
    F25519 prefix[kOnionHalf + 1];
    const F25519 one = f25519_from_u32(1u);
    F25519 cross;
    f25519_mul(cross, px, py);
    F25519 running = one;
    for (int i = 0; i <= kOnionHalf; ++i) {
        F25519 w;
        F25519 m;
        f25519_load(w, table + kOnionStepWords * i + 16);
        f25519_mul(m, w, cross);
        f25519_sqr(m, m);
        f25519_sub(m, one, m);
        f25519_mul(running, running, m);
        prefix[i] = running;
    }
    F25519 inverse;
    f25519_inv(inverse, running);

    uint32_t hit = 0u;
    {
        F25519 center;
        f25519_freeze(center, py);
        if (onion_prefilter(center, target) && onion_confirm(center, px, target)) {
            hit = static_cast<uint32_t>(kOnionHalf + 1);
        }
    }

    F25519 next_x = px;
    F25519 next_y = py;
    for (int i = kOnionHalf; i >= 0; --i) {
        F25519 u;
        F25519 v;
        F25519 w;
        f25519_load(u, table + kOnionStepWords * i);
        f25519_load(v, table + kOnionStepWords * i + 8);
        f25519_load(w, table + kOnionStepWords * i + 16);
        F25519 m;
        f25519_mul(m, w, cross);
        F25519 inv_i;
        if (i > 0) {
            F25519 d;
            f25519_mul(inv_i, inverse, prefix[i - 1]);
            f25519_sqr(d, m);
            f25519_sub(d, one, d);
            f25519_mul(inverse, inverse, d);
        } else {
            inv_i = inverse;
        }
        F25519 m1;
        F25519 m2;
        F25519 scaled;
        F25519 plus;
        F25519 minus;
        f25519_mul(m1, py, v);
        f25519_mul(m2, px, u);
        f25519_mul(scaled, m, inv_i);
        f25519_add(plus, inv_i, scaled);
        f25519_sub(minus, inv_i, scaled);

        F25519 sum_y;
        f25519_add(sum_y, m1, m2);
        if (i == kOnionHalf) {
            F25519 c1;
            F25519 c2;
            F25519 sum_x;
            f25519_mul(next_y, sum_y, plus);
            f25519_mul(c1, px, v);
            f25519_mul(c2, py, u);
            f25519_add(sum_x, c1, c2);
            f25519_mul(next_x, sum_x, minus);
            continue;
        }

        const int j = i + 1;
        F25519 cy;
        f25519_mul(cy, sum_y, plus);
        f25519_freeze(cy, cy);
        if (onion_prefilter(cy, target)) {
            F25519 c1;
            F25519 c2;
            F25519 sum_x;
            F25519 cx;
            f25519_mul(c1, px, v);
            f25519_mul(c2, py, u);
            f25519_add(sum_x, c1, c2);
            f25519_mul(cx, sum_x, minus);
            if (onion_confirm(cy, cx, target)) {
                hit = static_cast<uint32_t>(kOnionHalf + 1 + j);
            }
        }
        F25519 diff_y;
        f25519_sub(diff_y, m1, m2);
        f25519_mul(cy, diff_y, minus);
        f25519_freeze(cy, cy);
        if (onion_prefilter(cy, target)) {
            F25519 c1;
            F25519 c2;
            F25519 diff_x;
            F25519 cx;
            f25519_mul(c1, px, v);
            f25519_mul(c2, py, u);
            f25519_sub(diff_x, c1, c2);
            f25519_mul(cx, diff_x, plus);
            if (onion_confirm(cy, cx, target)) {
                hit = static_cast<uint32_t>(kOnionHalf + 1 - j);
            }
        }
    }
    px = next_x;
    py = next_y;
    return hit;
}

VG_HOST_DEVICE uint32_t onion_key_thread(uint32_t* point, uint32_t batches, const uint32_t* table, const OnionTarget& target)
{
    F25519 x;
    F25519 y;
    f25519_load(x, point);
    f25519_load(y, point + 8);
    for (uint32_t b = 0; b < batches; ++b) {
        const uint32_t index = onion_key_batch(x, y, table, target);
        if (index != 0u) {
            return b * static_cast<uint32_t>(kOnionBatch) + index;
        }
    }
    f25519_store(point, x);
    f25519_store(point + 8, y);
    return 0u;
}

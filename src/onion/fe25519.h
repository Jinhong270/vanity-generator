#pragma once

#include "../common/vg_common.h"

struct F25519 {
    uint32_t v[8];
};

VG_HOST_DEVICE F25519 f25519_from_u32(uint32_t x)
{
    F25519 r;
    r.v[0] = x;
    VG_UNROLL
    for (int i = 1; i < 8; ++i) {
        r.v[i] = 0u;
    }
    return r;
}

VG_HOST_DEVICE void f25519_load(F25519& r, const uint32_t* p)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[i] = p[i];
    }
}

VG_HOST_DEVICE void f25519_store(uint32_t* p, const F25519& a)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        p[i] = a.v[i];
    }
}

VG_HOST_DEVICE void f25519_add(F25519& r, const F25519& a, const F25519& b)
{
    uint64_t c = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += static_cast<uint64_t>(a.v[i]) + b.v[i];
        r.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    c *= 38u;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += r.v[i];
        r.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    r.v[0] += static_cast<uint32_t>(c) * 38u;
}

VG_HOST_DEVICE void f25519_sub(F25519& r, const F25519& a, const F25519& b)
{
    uint64_t borrow = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint64_t d = static_cast<uint64_t>(a.v[i]) - b.v[i] - borrow;
        r.v[i] = static_cast<uint32_t>(d);
        borrow = (d >> 32) & 1u;
    }
    uint64_t take = borrow * 38u;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint64_t d = static_cast<uint64_t>(r.v[i]) - take;
        r.v[i] = static_cast<uint32_t>(d);
        take = (d >> 32) & 1u;
    }
    r.v[0] -= static_cast<uint32_t>(take) * 38u;
}

VG_HOST_DEVICE void f25519_reduce(F25519& r, const uint32_t t[16])
{
    uint64_t c = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += static_cast<uint64_t>(t[i]) + static_cast<uint64_t>(t[8 + i]) * 38u;
        r.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    c *= 38u;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += r.v[i];
        r.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    r.v[0] += static_cast<uint32_t>(c) * 38u;
}

VG_HOST_DEVICE void f25519_mul(F25519& r, const F25519& a, const F25519& b)
{
    uint32_t t[16];
    VG_UNROLL
    for (int i = 0; i < 16; ++i) {
        t[i] = 0u;
    }
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        uint64_t carry = 0;
        VG_UNROLL
        for (int j = 0; j < 8; ++j) {
            const uint64_t cur = static_cast<uint64_t>(a.v[i]) * b.v[j] + t[i + j] + carry;
            t[i + j] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
        }
        t[i + 8] = static_cast<uint32_t>(carry);
    }
    f25519_reduce(r, t);
}

VG_HOST_DEVICE void f25519_sqr(F25519& r, const F25519& a)
{
    uint32_t t[16];
    VG_UNROLL
    for (int i = 0; i < 16; ++i) {
        t[i] = 0u;
    }
    VG_UNROLL
    for (int i = 0; i < 7; ++i) {
        uint64_t carry = 0;
        VG_UNROLL
        for (int j = i + 1; j < 8; ++j) {
            const uint64_t cur = static_cast<uint64_t>(a.v[i]) * a.v[j] + t[i + j] + carry;
            t[i + j] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
        }
        t[i + 8] = static_cast<uint32_t>(carry);
    }
    uint32_t top = 0u;
    VG_UNROLL
    for (int i = 0; i < 16; ++i) {
        const uint32_t next = t[i] >> 31;
        t[i] = (t[i] << 1) | top;
        top = next;
    }
    uint64_t c = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += static_cast<uint64_t>(a.v[i]) * a.v[i] + t[2 * i];
        t[2 * i] = static_cast<uint32_t>(c);
        c >>= 32;
        c += t[2 * i + 1];
        t[2 * i + 1] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    f25519_reduce(r, t);
}

VG_HOST_DEVICE void f25519_sqr_n(F25519& r, const F25519& a, int n)
{
    f25519_sqr(r, a);
    for (int i = 1; i < n; ++i) {
        f25519_sqr(r, r);
    }
}

VG_NOINLINE void f25519_inv(F25519& r, const F25519& z)
{
    F25519 t0, t1, t2, t3;
    f25519_sqr(t0, z);
    f25519_sqr_n(t1, t0, 2);
    f25519_mul(t1, z, t1);
    f25519_mul(t0, t0, t1);
    f25519_sqr(t2, t0);
    f25519_mul(t1, t1, t2);
    f25519_sqr_n(t2, t1, 5);
    f25519_mul(t1, t2, t1);
    f25519_sqr_n(t2, t1, 10);
    f25519_mul(t2, t2, t1);
    f25519_sqr_n(t3, t2, 20);
    f25519_mul(t2, t3, t2);
    f25519_sqr_n(t2, t2, 10);
    f25519_mul(t1, t2, t1);
    f25519_sqr_n(t2, t1, 50);
    f25519_mul(t2, t2, t1);
    f25519_sqr_n(t3, t2, 100);
    f25519_mul(t2, t3, t2);
    f25519_sqr_n(t2, t2, 50);
    f25519_mul(t1, t2, t1);
    f25519_sqr_n(t1, t1, 5);
    f25519_mul(r, t1, t0);
}

VG_HOST_DEVICE void f25519_freeze(F25519& r, const F25519& a)
{
    F25519 v = a;
    const uint32_t top = v.v[7] >> 31;
    v.v[7] &= 0x7FFFFFFFu;
    uint64_t c = static_cast<uint64_t>(top) * 19u;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += v.v[i];
        v.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    F25519 t;
    c = 19u;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += v.v[i];
        t.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    const uint32_t mask = 0u - (t.v[7] >> 31);
    t.v[7] &= 0x7FFFFFFFu;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[i] = (t.v[i] & mask) | (v.v[i] & ~mask);
    }
}

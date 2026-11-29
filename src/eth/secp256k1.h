#pragma once

#include "../common/vg_common.h"

struct U256 {
    uint32_t v[8];
};

using Fe = U256;
using Sc = U256;

struct Aff {
    Fe x;
    Fe y;
};

struct Pt {
    Fe x;
    Fe y;
    Fe z;
};

constexpr int kBaseWindows = 64;
constexpr int kBaseWindowEntries = 15;
constexpr int kBaseTableSize = kBaseWindows * kBaseWindowEntries;

VG_HOST_DEVICE U256 u256_from_u32(uint32_t x)
{
    U256 r;
    r.v[0] = x;
    VG_UNROLL
    for (int i = 1; i < 8; ++i) {
        r.v[i] = 0u;
    }
    return r;
}

VG_HOST_DEVICE bool u256_is_zero(const U256& a)
{
    uint32_t acc = 0u;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        acc |= a.v[i];
    }
    return acc == 0u;
}

VG_HOST_DEVICE bool u256_equal(const U256& a, const U256& b)
{
    uint32_t acc = 0u;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        acc |= a.v[i] ^ b.v[i];
    }
    return acc == 0u;
}

VG_HOST_DEVICE uint32_t u256_add(U256& r, const U256& a, const U256& b)
{
    uint64_t c = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        c += static_cast<uint64_t>(a.v[i]) + b.v[i];
        r.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    return static_cast<uint32_t>(c);
}

VG_HOST_DEVICE uint32_t u256_sub(U256& r, const U256& a, const U256& b)
{
    uint64_t borrow = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint64_t d = static_cast<uint64_t>(a.v[i]) - b.v[i] - borrow;
        r.v[i] = static_cast<uint32_t>(d);
        borrow = (d >> 32) & 1u;
    }
    return static_cast<uint32_t>(borrow);
}

VG_HOST_DEVICE void u256_from_be(U256& r, const uint8_t* b)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[7 - i] = (static_cast<uint32_t>(b[4 * i]) << 24) | (static_cast<uint32_t>(b[4 * i + 1]) << 16) |
                     (static_cast<uint32_t>(b[4 * i + 2]) << 8) | static_cast<uint32_t>(b[4 * i + 3]);
    }
}

VG_HOST_DEVICE void u256_to_be(const U256& a, uint8_t* b)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint32_t w = a.v[7 - i];
        b[4 * i] = static_cast<uint8_t>(w >> 24);
        b[4 * i + 1] = static_cast<uint8_t>(w >> 16);
        b[4 * i + 2] = static_cast<uint8_t>(w >> 8);
        b[4 * i + 3] = static_cast<uint8_t>(w);
    }
}

VG_HOST_DEVICE void fe_load(Fe& r, const uint32_t* p)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[i] = p[i];
    }
}

VG_HOST_DEVICE void fe_store(uint32_t* p, const Fe& a)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        p[i] = a.v[i];
    }
}

VG_HOST_DEVICE U256 secp_order()
{
    U256 n;
    n.v[0] = 0xD0364141u;
    n.v[1] = 0xBFD25E8Cu;
    n.v[2] = 0xAF48A03Bu;
    n.v[3] = 0xBAAEDCE6u;
    n.v[4] = 0xFFFFFFFEu;
    n.v[5] = 0xFFFFFFFFu;
    n.v[6] = 0xFFFFFFFFu;
    n.v[7] = 0xFFFFFFFFu;
    return n;
}

VG_HOST_DEVICE uint32_t fe_add_fold(Fe& r, const Fe& a)
{
    uint64_t c = static_cast<uint64_t>(a.v[0]) + 977u;
    r.v[0] = static_cast<uint32_t>(c);
    c >>= 32;
    c += static_cast<uint64_t>(a.v[1]) + 1u;
    r.v[1] = static_cast<uint32_t>(c);
    c >>= 32;
    VG_UNROLL
    for (int i = 2; i < 8; ++i) {
        c += a.v[i];
        r.v[i] = static_cast<uint32_t>(c);
        c >>= 32;
    }
    return static_cast<uint32_t>(c);
}

VG_HOST_DEVICE void fe_add(Fe& r, const Fe& a, const Fe& b)
{
    Fe s;
    const uint32_t c1 = u256_add(s, a, b);
    Fe t;
    const uint32_t c2 = fe_add_fold(t, s);
    const uint32_t mask = 0u - (c1 | c2);
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[i] = (t.v[i] & mask) | (s.v[i] & ~mask);
    }
}

VG_HOST_DEVICE void fe_sub(Fe& r, const Fe& a, const Fe& b)
{
    Fe d;
    const uint32_t borrow = u256_sub(d, a, b);
    Fe fold;
    fold.v[0] = 977u;
    fold.v[1] = 1u;
    VG_UNROLL
    for (int i = 2; i < 8; ++i) {
        fold.v[i] = 0u;
    }
    Fe t;
    u256_sub(t, d, fold);
    const uint32_t mask = 0u - borrow;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[i] = (t.v[i] & mask) | (d.v[i] & ~mask);
    }
}

VG_HOST_DEVICE void fe_reduce(Fe& r, const uint32_t t[16])
{
    uint32_t w[8];
    uint64_t carry = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        uint64_t cur = static_cast<uint64_t>(t[i]) + static_cast<uint64_t>(t[8 + i]) * 977u + carry;
        if (i > 0) {
            cur += t[7 + i];
        }
        w[i] = static_cast<uint32_t>(cur);
        carry = cur >> 32;
    }
    const uint64_t top = carry + t[15];

    uint64_t c2 = static_cast<uint64_t>(w[0]) + top * 977u;
    w[0] = static_cast<uint32_t>(c2);
    c2 >>= 32;
    c2 += static_cast<uint64_t>(w[1]) + top;
    w[1] = static_cast<uint32_t>(c2);
    c2 >>= 32;
    VG_UNROLL
    for (int i = 2; i < 8; ++i) {
        c2 += w[i];
        w[i] = static_cast<uint32_t>(c2);
        c2 >>= 32;
    }

    uint64_t c3 = static_cast<uint64_t>(w[0]) + c2 * 977u;
    w[0] = static_cast<uint32_t>(c3);
    c3 >>= 32;
    c3 += static_cast<uint64_t>(w[1]) + c2;
    w[1] = static_cast<uint32_t>(c3);
    c3 >>= 32;
    VG_UNROLL
    for (int i = 2; i < 8; ++i) {
        c3 += w[i];
        w[i] = static_cast<uint32_t>(c3);
        c3 >>= 32;
    }

    Fe v;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        v.v[i] = w[i];
    }
    Fe u;
    const uint32_t overflow = fe_add_fold(u, v);
    const uint32_t mask = 0u - overflow;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[i] = (u.v[i] & mask) | (v.v[i] & ~mask);
    }
}

VG_HOST_DEVICE void fe_mul(Fe& r, const Fe& a, const Fe& b)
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
    fe_reduce(r, t);
}

VG_HOST_DEVICE void fe_sqr(Fe& r, const Fe& a)
{
    fe_mul(r, a, a);
}

VG_HOST_DEVICE void fe_sqr_n(Fe& r, const Fe& a, int n)
{
    fe_sqr(r, a);
    for (int i = 1; i < n; ++i) {
        fe_sqr(r, r);
    }
}

VG_NOINLINE void fe_inv(Fe& r, const Fe& a)
{
    Fe x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223, t;
    fe_sqr(x2, a);
    fe_mul(x2, x2, a);
    fe_sqr(x3, x2);
    fe_mul(x3, x3, a);
    fe_sqr_n(x6, x3, 3);
    fe_mul(x6, x6, x3);
    fe_sqr_n(x9, x6, 3);
    fe_mul(x9, x9, x3);
    fe_sqr_n(x11, x9, 2);
    fe_mul(x11, x11, x2);
    fe_sqr_n(x22, x11, 11);
    fe_mul(x22, x22, x11);
    fe_sqr_n(x44, x22, 22);
    fe_mul(x44, x44, x22);
    fe_sqr_n(x88, x44, 44);
    fe_mul(x88, x88, x44);
    fe_sqr_n(x176, x88, 88);
    fe_mul(x176, x176, x88);
    fe_sqr_n(x220, x176, 44);
    fe_mul(x220, x220, x44);
    fe_sqr_n(x223, x220, 3);
    fe_mul(x223, x223, x3);
    fe_sqr_n(t, x223, 23);
    fe_mul(t, t, x22);
    fe_sqr_n(t, t, 5);
    fe_mul(t, t, a);
    fe_sqr_n(t, t, 3);
    fe_mul(t, t, x2);
    fe_sqr_n(t, t, 2);
    fe_mul(r, t, a);
}

VG_HOST_DEVICE bool sc_less_than_order(const Sc& a)
{
    Sc t;
    return u256_sub(t, a, secp_order()) == 1u;
}

VG_HOST_DEVICE bool sc_is_valid(const Sc& a)
{
    return !u256_is_zero(a) && sc_less_than_order(a);
}

VG_HOST_DEVICE void sc_add(Sc& r, const Sc& a, const Sc& b)
{
    Sc s;
    const uint32_t carry = u256_add(s, a, b);
    Sc t;
    const uint32_t borrow = u256_sub(t, s, secp_order());
    const uint32_t mask = 0u - (carry | (borrow ^ 1u));
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r.v[i] = (t.v[i] & mask) | (s.v[i] & ~mask);
    }
}

VG_HOST_DEVICE void pt_set_infinity(Pt& p)
{
    p.x = u256_from_u32(0u);
    p.y = u256_from_u32(1u);
    p.z = u256_from_u32(0u);
}

VG_HOST_DEVICE void pt_from_affine(Pt& p, const Aff& a)
{
    p.x = a.x;
    p.y = a.y;
    p.z = u256_from_u32(1u);
}

VG_HOST_DEVICE void pt_add(Pt& r, const Pt& p, const Pt& q)
{
    Fe t0, t1, t2, t3, t4, x3, y3, z3;
    const Fe b3 = u256_from_u32(21u);
    fe_mul(t0, p.x, q.x);
    fe_mul(t1, p.y, q.y);
    fe_mul(t2, p.z, q.z);
    fe_add(t3, p.x, p.y);
    fe_add(t4, q.x, q.y);
    fe_mul(t3, t3, t4);
    fe_add(t4, t0, t1);
    fe_sub(t3, t3, t4);
    fe_add(t4, p.y, p.z);
    fe_add(x3, q.y, q.z);
    fe_mul(t4, t4, x3);
    fe_add(x3, t1, t2);
    fe_sub(t4, t4, x3);
    fe_add(x3, p.x, p.z);
    fe_add(y3, q.x, q.z);
    fe_mul(x3, x3, y3);
    fe_add(y3, t0, t2);
    fe_sub(y3, x3, y3);
    fe_add(x3, t0, t0);
    fe_add(t0, x3, t0);
    fe_mul(t2, b3, t2);
    fe_add(z3, t1, t2);
    fe_sub(t1, t1, t2);
    fe_mul(y3, b3, y3);
    fe_mul(x3, t4, y3);
    fe_mul(t2, t3, t1);
    fe_sub(x3, t2, x3);
    fe_mul(y3, y3, t0);
    fe_mul(t1, t1, z3);
    fe_add(y3, t1, y3);
    fe_mul(t0, t0, t3);
    fe_mul(z3, z3, t4);
    fe_add(z3, z3, t0);
    r.x = x3;
    r.y = y3;
    r.z = z3;
}

VG_HOST_DEVICE bool pt_to_affine(Aff& a, const Pt& p)
{
    if (u256_is_zero(p.z)) {
        return false;
    }
    Fe zi;
    fe_inv(zi, p.z);
    fe_mul(a.x, p.x, zi);
    fe_mul(a.y, p.y, zi);
    return true;
}

VG_HOST_DEVICE void base_select(Pt& out, const Aff* entries, uint32_t digit)
{
    Fe x = u256_from_u32(0u);
    Fe y = u256_from_u32(0u);
    uint32_t z = 0u;
    for (uint32_t j = 1; j <= 15u; ++j) {
        const uint32_t mask = 0u - (((j ^ digit) - 1u) >> 31);
        const Aff& e = entries[j - 1u];
        VG_UNROLL
        for (int i = 0; i < 8; ++i) {
            x.v[i] |= e.x.v[i] & mask;
            y.v[i] |= e.y.v[i] & mask;
        }
        z |= mask & 1u;
    }
    y.v[0] |= (0u - (((digit ^ 0u) - 1u) >> 31)) & 1u;
    out.x = x;
    out.y = y;
    out.z = u256_from_u32(z);
}

VG_NOINLINE void ec_mul_base(Pt& out, const Sc& k, const Aff* table)
{
    pt_set_infinity(out);
    for (int w = 0; w < kBaseWindows; ++w) {
        const uint32_t digit = (k.v[w >> 3] >> ((w & 7) * 4)) & 15u;
        Pt selected;
        base_select(selected, table + w * kBaseWindowEntries, digit);
        pt_add(out, out, selected);
    }
}

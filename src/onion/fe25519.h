#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "../common/uint256.h"
#endif

typedef struct F25519 {
    uint32_t v[8];
} F25519;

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

VG_HOST_DEVICE void f25519_load(F25519* r, VG_GLOBAL const uint32_t* p)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r->v[i] = p[i];
    }
}

VG_HOST_DEVICE void f25519_store(VG_GLOBAL uint32_t* p, VG_IN(F25519) a)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        p[i] = a.v[i];
    }
}

VG_HOST_DEVICE void f25519_add(F25519* r, VG_IN(F25519) a, VG_IN(F25519) b)
{
    const uint32_t c = vg_add_256(r->v, a.v, b.v);
    const F25519 fold = f25519_from_u32(c * 38u);
    const uint32_t top = vg_add_256(r->v, r->v, fold.v);
    r->v[0] += top * 38u;
}

VG_HOST_DEVICE void f25519_sub(F25519* r, VG_IN(F25519) a, VG_IN(F25519) b)
{
    const uint32_t c = vg_sub_256(r->v, a.v, b.v);
    const F25519 fold = f25519_from_u32(c * 38u);
    const uint32_t top = vg_sub_256(r->v, r->v, fold.v);
    r->v[0] -= top * 38u;
}

VG_HOST_DEVICE void f25519_reduce(F25519* r, const uint32_t t[16])
{
    const uint32_t c = vg_mul_add_word(r->v, t + 8, 38u, t);
    const F25519 fold = f25519_from_u32(c * 38u);
    const uint32_t top = vg_add_256(r->v, r->v, fold.v);
    r->v[0] += top * 38u;
}

VG_HOST_DEVICE void f25519_mul(F25519* r, VG_IN(F25519) a, VG_IN(F25519) b)
{
    uint32_t t[16];
    vg_mul_256(t, a.v, b.v);
    f25519_reduce(r, t);
}

VG_HOST_DEVICE void f25519_sqr(F25519* r, VG_IN(F25519) a)
{
    uint32_t t[16];
    vg_square_256(t, a.v);
    f25519_reduce(r, t);
}

VG_HOST_DEVICE void f25519_sqr_n(F25519* r, VG_IN(F25519) a, int n)
{
    f25519_sqr(r, a);
    for (int i = 1; i < n; ++i) {
        f25519_sqr(r, *r);
    }
}

VG_NOINLINE void f25519_inv(F25519* r, VG_IN(F25519) z)
{
    F25519 t0, t1, t2, t3;
    f25519_sqr(&t0, z);
    f25519_sqr_n(&t1, t0, 2);
    f25519_mul(&t1, z, t1);
    f25519_mul(&t0, t0, t1);
    f25519_sqr(&t2, t0);
    f25519_mul(&t1, t1, t2);
    f25519_sqr_n(&t2, t1, 5);
    f25519_mul(&t1, t2, t1);
    f25519_sqr_n(&t2, t1, 10);
    f25519_mul(&t2, t2, t1);
    f25519_sqr_n(&t3, t2, 20);
    f25519_mul(&t2, t3, t2);
    f25519_sqr_n(&t2, t2, 10);
    f25519_mul(&t1, t2, t1);
    f25519_sqr_n(&t2, t1, 50);
    f25519_mul(&t2, t2, t1);
    f25519_sqr_n(&t3, t2, 100);
    f25519_mul(&t2, t3, t2);
    f25519_sqr_n(&t2, t2, 50);
    f25519_mul(&t1, t2, t1);
    f25519_sqr_n(&t1, t1, 5);
    f25519_mul(r, t1, t0);
}

VG_HOST_DEVICE void f25519_freeze(F25519* r, VG_IN(F25519) a)
{
    F25519 v = a;
    const uint32_t top = v.v[7] >> 31;
    v.v[7] &= 0x7FFFFFFFu;
    const F25519 fold = f25519_from_u32(top * 19u);
    const F25519 nineteen = f25519_from_u32(19u);
    F25519 t;
    vg_add_256(v.v, v.v, fold.v);
    vg_add_256(t.v, v.v, nineteen.v);
    const uint32_t mask = 0u - (t.v[7] >> 31);
    t.v[7] &= 0x7FFFFFFFu;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        r->v[i] = (t.v[i] & mask) | (v.v[i] & ~mask);
    }
}

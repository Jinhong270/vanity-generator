#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "vg_common.h"
#endif

#if defined(__CUDA_ARCH__) || (defined(__NV_CL_C_VERSION) && !defined(VG_PORTABLE))
#define VG_PTX 1
#endif

VG_HOST_DEVICE uint32_t vg_add_256(uint32_t r[8], const uint32_t a[8], const uint32_t b[8])
{
#if defined(VG_PTX)
    uint32_t c;
    asm(
        "{ .reg .u32 t<8>;\n\t"
        "add.cc.u32 t0, %9, %17;\n\t"
        "addc.cc.u32 t1, %10, %18;\n\t"
        "addc.cc.u32 t2, %11, %19;\n\t"
        "addc.cc.u32 t3, %12, %20;\n\t"
        "addc.cc.u32 t4, %13, %21;\n\t"
        "addc.cc.u32 t5, %14, %22;\n\t"
        "addc.cc.u32 t6, %15, %23;\n\t"
        "addc.cc.u32 t7, %16, %24;\n\t"
        "addc.u32 %8, 0, 0;\n\t"
        "mov.u32 %0, t0; mov.u32 %1, t1;\n\t"
        "mov.u32 %2, t2; mov.u32 %3, t3;\n\t"
        "mov.u32 %4, t4; mov.u32 %5, t5;\n\t"
        "mov.u32 %6, t6; mov.u32 %7, t7;\n\t"
        "}\n\t"
        : "=r"(r[0]), "=r"(r[1]), "=r"(r[2]), "=r"(r[3]),
          "=r"(r[4]), "=r"(r[5]), "=r"(r[6]), "=r"(r[7]), "=r"(c)
        : "r"(a[0]), "r"(a[1]), "r"(a[2]), "r"(a[3]),
          "r"(a[4]), "r"(a[5]), "r"(a[6]), "r"(a[7]),
          "r"(b[0]), "r"(b[1]), "r"(b[2]), "r"(b[3]),
          "r"(b[4]), "r"(b[5]), "r"(b[6]), "r"(b[7]));
    return c;
#else
    uint64_t c = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint64_t v = (uint64_t)a[i] + b[i] + c;
        r[i] = (uint32_t)v;
        c = v >> 32;
    }
    return (uint32_t)c;
#endif
}

VG_HOST_DEVICE uint32_t vg_sub_256(uint32_t r[8], const uint32_t a[8], const uint32_t b[8])
{
#if defined(VG_PTX)
    uint32_t c;
    asm(
        "{ .reg .u32 t<8>;\n\t"
        "sub.cc.u32 t0, %9, %17;\n\t"
        "subc.cc.u32 t1, %10, %18;\n\t"
        "subc.cc.u32 t2, %11, %19;\n\t"
        "subc.cc.u32 t3, %12, %20;\n\t"
        "subc.cc.u32 t4, %13, %21;\n\t"
        "subc.cc.u32 t5, %14, %22;\n\t"
        "subc.cc.u32 t6, %15, %23;\n\t"
        "subc.cc.u32 t7, %16, %24;\n\t"
        "subc.u32 %8, 0, 0;\n\t"
        "mov.u32 %0, t0; mov.u32 %1, t1;\n\t"
        "mov.u32 %2, t2; mov.u32 %3, t3;\n\t"
        "mov.u32 %4, t4; mov.u32 %5, t5;\n\t"
        "mov.u32 %6, t6; mov.u32 %7, t7;\n\t"
        "}\n\t"
        : "=r"(r[0]), "=r"(r[1]), "=r"(r[2]), "=r"(r[3]),
          "=r"(r[4]), "=r"(r[5]), "=r"(r[6]), "=r"(r[7]), "=r"(c)
        : "r"(a[0]), "r"(a[1]), "r"(a[2]), "r"(a[3]),
          "r"(a[4]), "r"(a[5]), "r"(a[6]), "r"(a[7]),
          "r"(b[0]), "r"(b[1]), "r"(b[2]), "r"(b[3]),
          "r"(b[4]), "r"(b[5]), "r"(b[6]), "r"(b[7]));
    return 0u - c;
#else
    uint64_t c = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint64_t v = (uint64_t)a[i] - b[i] - c;
        r[i] = (uint32_t)v;
        c = (v >> 32) & 1u;
    }
    return (uint32_t)c;
#endif
}

VG_HOST_DEVICE uint32_t vg_mul_add_word(uint32_t r[8], const uint32_t a[8], uint32_t b, const uint32_t add[8])
{
#if defined(VG_PTX)
    uint32_t lo[8], hi[8];
    uint32_t last = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint64_t v = (uint64_t)a[i] * b + add[i];
        lo[i] = (uint32_t)v;
        hi[i] = last;
        last = (uint32_t)(v >> 32);
    }
    return vg_add_256(r, lo, hi) + last;
#else
    uint64_t carry = 0;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        const uint64_t v = (uint64_t)a[i] * b + add[i] + carry;
        r[i] = (uint32_t)v;
        carry = v >> 32;
    }
    return (uint32_t)carry;
#endif
}

VG_HOST_DEVICE void vg_mul_256(uint32_t t[16], const uint32_t a[8], const uint32_t b[8])
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        t[i] = 0u;
    }
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        t[i + 8] = vg_mul_add_word(t + i, b, a[i], t + i);
    }
}

VG_HOST_DEVICE void vg_square_256(uint32_t t[16], const uint32_t a[8])
{
    VG_UNROLL
    for (int i = 0; i < 16; ++i) {
        t[i] = 0u;
    }
    VG_UNROLL
    for (int i = 0; i < 7; ++i) {
        uint64_t carry = 0;
        VG_UNROLL
        for (int j = i + 1; j < 8; ++j) {
            const uint64_t cur = (uint64_t)(a[i]) * a[j] + t[i + j] + carry;
            t[i + j] = (uint32_t)(cur);
            carry = cur >> 32;
        }
        t[i + 8] = (uint32_t)(carry);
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
        c += (uint64_t)(a[i]) * a[i] + t[2 * i];
        t[2 * i] = (uint32_t)(c);
        c >>= 32;
        c += t[2 * i + 1];
        t[2 * i + 1] = (uint32_t)(c);
        c >>= 32;
    }
}

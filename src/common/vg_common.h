#if defined(__OPENCL_C_VERSION__)
typedef uchar uint8_t;
typedef uint uint32_t;
typedef ulong uint64_t;
#define VG_GLOBAL __global
#define VG_IN(type) const type
#define VG_HOST_DEVICE static inline
#define VG_NOINLINE static
#if defined(VG_PORTABLE)
#define VG_UNROLL
#else
#define VG_UNROLL _Pragma("unroll")
#endif
#else
#pragma once

#include <cstddef>
#include <cstdint>

#define VG_GLOBAL
#define VG_IN(type) const type&

#if defined(__CUDACC__)
#define VG_HOST_DEVICE __host__ __device__ __forceinline__
#define VG_NOINLINE static __host__ __device__ __noinline__
#else
#define VG_HOST_DEVICE inline
#define VG_NOINLINE inline
#endif

#if defined(__CUDA_ARCH__)
#define VG_UNROLL _Pragma("unroll")
#else
#define VG_UNROLL
#endif
#endif

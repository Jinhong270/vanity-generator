#pragma once

#include <cstddef>
#include <cstdint>

#include "sha1_search.h"

#if defined(__CUDACC__)
#define VG_NOINLINE static __host__ __device__ __noinline__
#else
#define VG_NOINLINE inline
#endif

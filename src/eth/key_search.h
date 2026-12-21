#if !defined(__OPENCL_C_VERSION__)
#pragma once
#endif

#if defined(__OPENCL_C_VERSION__)
#if defined(VG_TRON)
typedef TronTarget Target;
#else
typedef EthTarget Target;
#endif
#define VG_TARGET_TEMPLATE
#else
#define VG_TARGET_TEMPLATE template <typename Target>
#endif

VG_TARGET_TEMPLATE
VG_HOST_DEVICE uint32_t eth_key_batch(Fe* px, Fe* py, VG_GLOBAL const uint32_t* multiples, VG_IN(Target) target)
{
    Fe prefix[kEthBatch];
    const Fe one = u256_from_u32(1u);
    Fe running = one;
    for (int i = 0; i < kEthBatch; ++i) {
        Fe gx;
        fe_load(&gx, multiples + 16 * i);
        Fe dx;
        fe_sub(&dx, gx, *px);
        if (u256_is_zero(dx)) {
            dx = one;
        }
        if (i == 0) {
            running = dx;
        } else {
            fe_mul(&running, running, dx);
        }
        prefix[i] = running;
    }
    Fe inv_all;
    fe_inv(&inv_all, running);
    uint32_t hit = 0;
    Fe next_x = *px;
    Fe next_y = *py;
    for (int i = kEthBatch - 1; i >= 0; --i) {
        Fe gx;
        Fe gy;
        fe_load(&gx, multiples + 16 * i);
        fe_load(&gy, multiples + 16 * i + 8);
        Fe inv_i;
        if (i > 0) {
            Fe dx;
            fe_sub(&dx, gx, *px);
            if (u256_is_zero(dx)) {
                dx = one;
            }
            fe_mul(&inv_i, inv_all, prefix[i - 1]);
            fe_mul(&inv_all, inv_all, dx);
        } else {
            inv_i = inv_all;
        }
        Fe num, lambda, lambda2, rx, ry, diff;
        fe_sub(&num, gy, *py);
        fe_mul(&lambda, num, inv_i);
        fe_sqr(&lambda2, lambda);
        fe_sub(&rx, lambda2, *px);
        fe_sub(&rx, rx, gx);
        fe_sub(&diff, *px, rx);
        fe_mul(&ry, lambda, diff);
        fe_sub(&ry, ry, *py);
        uint32_t words[5];
        keccak_address_words(rx, ry, words);
        if (address_hit(words, target)) {
            hit = (uint32_t)(i + 1);
        }
        if (i == kEthBatch - 1) {
            next_x = rx;
            next_y = ry;
        }
    }
    *px = next_x;
    *py = next_y;
    return hit;
}

VG_TARGET_TEMPLATE
VG_HOST_DEVICE uint32_t eth_key_thread(VG_GLOBAL uint32_t* point, uint32_t batches, VG_GLOBAL const uint32_t* multiples, VG_IN(Target) target)
{
    Fe px;
    Fe py;
    fe_load(&px, point);
    fe_load(&py, point + 8);
    for (uint32_t b = 0; b < batches; ++b) {
        const uint32_t index = eth_key_batch(&px, &py, multiples, target);
        if (index != 0u) {
            return b * (uint32_t)(kEthBatch) + index;
        }
    }
    fe_store(point, px);
    fe_store(point + 8, py);
    return 0u;
}

#undef VG_TARGET_TEMPLATE

#if !defined(__OPENCL_C_VERSION__)
#pragma once

#include "../common/vg_common.h"
#endif

VG_HOST_DEVICE uint64_t sha_rotr64(uint64_t x, int n)
{
    return (x >> n) | (x << (64 - n));
}

VG_HOST_DEVICE uint32_t sha_rotr32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

VG_HOST_DEVICE uint64_t sha_load_be64(const uint8_t* p)
{
    return ((uint64_t)(p[0]) << 56) | ((uint64_t)(p[1]) << 48) | ((uint64_t)(p[2]) << 40) |
           ((uint64_t)(p[3]) << 32) | ((uint64_t)(p[4]) << 24) | ((uint64_t)(p[5]) << 16) |
           ((uint64_t)(p[6]) << 8) | (uint64_t)(p[7]);
}

VG_HOST_DEVICE void sha_store_be64(uint8_t* p, uint64_t v)
{
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        p[i] = (uint8_t)(v >> (56 - 8 * i));
    }
}

VG_HOST_DEVICE void sha512_iv(uint64_t st[8])
{
    const uint64_t iv[8] = {
        0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
        0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull
    };
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        st[i] = iv[i];
    }
}

VG_HOST_DEVICE void sha512_compress_inline(uint64_t st[8], const uint64_t blk[16])
{
    const uint64_t k[80] = {
        0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
        0x3956c25bf348b538ull, 0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
        0xd807aa98a3030242ull, 0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
        0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
        0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
        0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
        0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
        0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull, 0x06ca6351e003826full, 0x142929670a0e6e70ull,
        0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
        0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
        0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
        0xd192e819d6ef5218ull, 0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
        0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
        0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
        0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
        0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
        0xca273eceea26619cull, 0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
        0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
        0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
        0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull
    };
    uint64_t w[16];
    VG_UNROLL
    for (int i = 0; i < 16; ++i) {
        w[i] = blk[i];
    }
    uint64_t a = st[0];
    uint64_t b = st[1];
    uint64_t c = st[2];
    uint64_t d = st[3];
    uint64_t e = st[4];
    uint64_t f = st[5];
    uint64_t g = st[6];
    uint64_t h = st[7];
    VG_UNROLL
    for (int i = 0; i < 80; ++i) {
        uint64_t wi;
        if (i < 16) {
            wi = w[i];
        } else {
            const uint64_t w15 = w[(i + 1) & 15];
            const uint64_t w2 = w[(i + 14) & 15];
            const uint64_t s0 = sha_rotr64(w15, 1) ^ sha_rotr64(w15, 8) ^ (w15 >> 7);
            const uint64_t s1 = sha_rotr64(w2, 19) ^ sha_rotr64(w2, 61) ^ (w2 >> 6);
            wi = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
            w[i & 15] = wi;
        }
        const uint64_t big_s1 = sha_rotr64(e, 14) ^ sha_rotr64(e, 18) ^ sha_rotr64(e, 41);
        const uint64_t ch = (e & f) ^ (~e & g);
        const uint64_t t1 = h + big_s1 + ch + k[i] + wi;
        const uint64_t big_s0 = sha_rotr64(a, 28) ^ sha_rotr64(a, 34) ^ sha_rotr64(a, 39);
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2 = big_s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
    st[4] += e;
    st[5] += f;
    st[6] += g;
    st[7] += h;
}

#if defined(__OPENCL_C_VERSION__) && !defined(VG_PORTABLE) && (defined(__NV_CL_C_VERSION) || defined(__clang__))
__attribute__((noinline))
#endif
VG_NOINLINE void sha512_compress(uint64_t st[8], const uint64_t blk[16])
{
    sha512_compress_inline(st, blk);
}

VG_HOST_DEVICE void sha512_hash_bytes(const uint8_t* data, uint32_t len, uint8_t out[64])
{
    uint64_t st[8];
    sha512_iv(st);
    uint64_t blk[16];
    uint32_t off = 0;
    while (len - off >= 128u) {
        for (int i = 0; i < 16; ++i) {
            blk[i] = sha_load_be64(data + off + 8 * i);
        }
        sha512_compress(st, blk);
        off += 128u;
    }
    uint8_t tail[256];
    for (int i = 0; i < 256; ++i) {
        tail[i] = 0;
    }
    const uint32_t rem = len - off;
    for (uint32_t i = 0; i < rem; ++i) {
        tail[i] = data[off + i];
    }
    tail[rem] = 0x80;
    const uint32_t blocks = (rem + 17u <= 128u) ? 1u : 2u;
    const uint64_t bits = (uint64_t)(len) * 8u;
    const uint32_t end = blocks * 128u;
    for (int i = 0; i < 8; ++i) {
        tail[end - 1u - (uint32_t)(i)] = (uint8_t)(bits >> (8 * i));
    }
    for (uint32_t b = 0; b < blocks; ++b) {
        for (int i = 0; i < 16; ++i) {
            blk[i] = sha_load_be64(tail + b * 128u + 8 * i);
        }
        sha512_compress(st, blk);
    }
    for (int i = 0; i < 8; ++i) {
        sha_store_be64(out + 8 * i, st[i]);
    }
}

VG_NOINLINE void hmac_sha512_init(const uint8_t* key, uint32_t key_len, uint64_t ipad[8], uint64_t opad[8])
{
    uint8_t kb[128];
    for (int i = 0; i < 128; ++i) {
        kb[i] = 0;
    }
    if (key_len > 128u) {
        uint8_t digest[64];
        sha512_hash_bytes(key, key_len, digest);
        for (int i = 0; i < 64; ++i) {
            kb[i] = digest[i];
        }
    } else {
        for (uint32_t i = 0; i < key_len; ++i) {
            kb[i] = key[i];
        }
    }
    uint64_t blk[16];
    sha512_iv(ipad);
    for (int i = 0; i < 16; ++i) {
        blk[i] = sha_load_be64(kb + 8 * i) ^ (uint64_t)0x3636363636363636ull;
    }
    sha512_compress(ipad, blk);
    sha512_iv(opad);
    for (int i = 0; i < 16; ++i) {
        blk[i] = sha_load_be64(kb + 8 * i) ^ (uint64_t)0x5c5c5c5c5c5c5c5cull;
    }
    sha512_compress(opad, blk);
}

VG_NOINLINE void hmac_sha512_oneblock(const uint8_t* key, uint32_t key_len, const uint8_t* data, uint32_t data_len, uint8_t out[64])
{
    uint64_t ipad[8];
    uint64_t opad[8];
    hmac_sha512_init(key, key_len, ipad, opad);
    uint8_t buf[128];
    for (int i = 0; i < 128; ++i) {
        buf[i] = 0;
    }
    for (uint32_t i = 0; i < data_len; ++i) {
        buf[i] = data[i];
    }
    buf[data_len] = 0x80;
    const uint64_t bits = ((uint64_t)128 + data_len) * 8;
    for (int i = 0; i < 8; ++i) {
        buf[127 - i] = (uint8_t)(bits >> (8 * i));
    }
    uint64_t blk[16];
    for (int i = 0; i < 16; ++i) {
        blk[i] = sha_load_be64(buf + 8 * i);
    }
    sha512_compress(ipad, blk);
    for (int i = 0; i < 8; ++i) {
        blk[i] = ipad[i];
    }
    blk[8] = 0x8000000000000000ull;
    for (int i = 9; i < 15; ++i) {
        blk[i] = 0ull;
    }
    blk[15] = 1536ull;
    sha512_compress(opad, blk);
    for (int i = 0; i < 8; ++i) {
        sha_store_be64(out + 8 * i, opad[i]);
    }
}

VG_HOST_DEVICE void hmac_sha512_blocks(const uint64_t ipad[8], const uint64_t opad[8], const uint64_t (*blocks)[16],
                                       uint32_t count, uint64_t out[8])
{
    uint64_t st[8];
    uint64_t blk[16];
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        st[i] = ipad[i];
    }
    for (uint32_t b = 0; b < count; ++b) {
        sha512_compress(st, blocks[b]);
    }
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        blk[i] = st[i];
    }
    blk[8] = 0x8000000000000000ull;
    VG_UNROLL
    for (int i = 9; i < 15; ++i) {
        blk[i] = 0ull;
    }
    blk[15] = 1536ull;
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        out[i] = opad[i];
    }
    sha512_compress(out, blk);
}

VG_HOST_DEVICE void pbkdf2_sha512_update(const uint64_t ipad[8], const uint64_t opad[8], uint64_t u[8], uint64_t t[8],
                                         uint32_t iterations)
{
    uint64_t blk[16] = {0};
    blk[8] = 0x8000000000000000ull;
    blk[15] = 1536ull;
#if defined(__CUDA_ARCH__) || (defined(__OPENCL_C_VERSION__) && !defined(VG_PORTABLE))
    _Pragma("unroll 1")
#endif
    for (bool outer = false; iterations; outer = !outer) {
        VG_UNROLL
        for (int i = 0; i < 8; ++i) {
            blk[i] = u[i];
            u[i] = outer ? opad[i] : ipad[i];
        }
        sha512_compress_inline(u, blk);
        if (outer) {
            --iterations;
            VG_UNROLL
            for (int i = 0; i < 8; ++i) {
                t[i] ^= u[i];
            }
        }
    }
}

VG_HOST_DEVICE void pbkdf2_sha512_2048(const uint64_t ipad[8], const uint64_t opad[8], const uint64_t (*salt)[16], uint32_t salt_blocks,
                                       uint64_t out[8])
{
    uint64_t u[8], t[8];
    hmac_sha512_blocks(ipad, opad, salt, salt_blocks, u);
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        t[i] = u[i];
    }
    pbkdf2_sha512_update(ipad, opad, u, t, 2047);
    VG_UNROLL
    for (int i = 0; i < 8; ++i) {
        out[i] = t[i];
    }
}

VG_HOST_DEVICE void sha256_compress(uint32_t h[8], const uint8_t buf[64])
{
    const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)(buf[4 * i]) << 24) | ((uint32_t)(buf[4 * i + 1]) << 16) |
               ((uint32_t)(buf[4 * i + 2]) << 8) | (uint32_t)(buf[4 * i + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = sha_rotr32(w[i - 15], 7) ^ sha_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = sha_rotr32(w[i - 2], 17) ^ sha_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0];
    uint32_t b = h[1];
    uint32_t c = h[2];
    uint32_t d = h[3];
    uint32_t e = h[4];
    uint32_t f = h[5];
    uint32_t g = h[6];
    uint32_t hh = h[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t big_s1 = sha_rotr32(e, 6) ^ sha_rotr32(e, 11) ^ sha_rotr32(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = hh + big_s1 + ch + k[i] + w[i];
        const uint32_t big_s0 = sha_rotr32(a, 2) ^ sha_rotr32(a, 13) ^ sha_rotr32(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = big_s0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

VG_HOST_DEVICE void sha256_hash_bytes(const uint8_t* data, uint32_t len, uint8_t out[32])
{
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    uint32_t offset = 0;
    while (len - offset >= 64) {
        sha256_compress(h, data + offset);
        offset += 64;
    }
    uint8_t buf[64] = {0};
    for (uint32_t i = offset; i < len; ++i) {
        buf[i - offset] = data[i];
    }
    buf[len - offset] = 0x80;
    if (len - offset >= 56) {
        sha256_compress(h, buf);
        for (int i = 0; i < 64; ++i) {
            buf[i] = 0;
        }
    }
    sha_store_be64(buf + 56, (uint64_t)len * 8);
    sha256_compress(h, buf);
    for (int i = 0; i < 8; ++i) {
        out[4 * i] = (uint8_t)(h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8);
        out[4 * i + 3] = (uint8_t)(h[i]);
    }
}

VG_HOST_DEVICE void sha256_oneblock(const uint8_t* data, uint32_t len, uint8_t out[32])
{
    sha256_hash_bytes(data, len, out);
}

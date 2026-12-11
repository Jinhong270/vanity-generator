#include "hash.h"

#include <algorithm>
#include <cstring>

#include "secure.h"

namespace {

constexpr uint32_t kSha256Init[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

constexpr uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr uint64_t kSha512Init[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

constexpr uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
inline uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

uint32_t load_be32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

uint64_t load_be64(const uint8_t* p)
{
    return (uint64_t(load_be32(p)) << 32) | load_be32(p + 4);
}

void store_be32(uint8_t* p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

void store_be64(uint8_t* p, uint64_t v)
{
    store_be32(p, static_cast<uint32_t>(v >> 32));
    store_be32(p + 4, static_cast<uint32_t>(v));
}

template <size_t Block, size_t LengthBytes>
size_t build_tail(const uint8_t* data, size_t size, uint8_t* tail)
{
    const size_t remainder = size % Block;
    std::memset(tail, 0, 2 * Block);
    if (remainder > 0) {
        std::memcpy(tail, data + (size - remainder), remainder);
    }
    tail[remainder] = 0x80;
    const size_t blocks = (remainder + 1 + LengthBytes <= Block) ? 1 : 2;
    const uint64_t bits = static_cast<uint64_t>(size) * 8;
    for (size_t i = 0; i < 8; ++i) {
        tail[blocks * Block - 1 - i] = static_cast<uint8_t>(bits >> (8 * i));
    }
    return blocks;
}

void sha1_compress(uint32_t h[5], const uint8_t* block)
{
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be32(block + 4 * i);
    }
    for (int i = 16; i < 80; ++i) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        const uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = temp;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    secure_wipe(w, sizeof(w));
}

void sha256_compress(uint32_t h[8], const uint8_t* block)
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be32(block + 4 * i);
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t big_s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = hh + big_s1 + ch + kSha256K[i] + w[i];
        const uint32_t big_s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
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
    secure_wipe(w, sizeof(w));
}

void sha512_compress(uint64_t h[8], const uint8_t* block)
{
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be64(block + 8 * i);
    }
    for (int i = 16; i < 80; ++i) {
        const uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        const uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; ++i) {
        const uint64_t big_s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        const uint64_t ch = (e & f) ^ (~e & g);
        const uint64_t t1 = hh + big_s1 + ch + kSha512K[i] + w[i];
        const uint64_t big_s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2 = big_s0 + maj;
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
    secure_wipe(w, sizeof(w));
}

}

Sha1Digest sha1(const uint8_t* data, size_t size)
{
    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    const size_t whole = size - size % 64;
    for (size_t offset = 0; offset < whole; offset += 64) {
        sha1_compress(h, data + offset);
    }
    uint8_t tail[128];
    const size_t blocks = build_tail<64, 8>(data, size, tail);
    for (size_t b = 0; b < blocks; ++b) {
        sha1_compress(h, tail + 64 * b);
    }
    secure_wipe(tail, sizeof(tail));
    Sha1Digest out;
    for (int i = 0; i < 5; ++i) {
        store_be32(&out[4 * i], h[i]);
    }
    secure_wipe(h, sizeof(h));
    return out;
}

Sha256Digest sha256(const uint8_t* data, size_t size)
{
    uint32_t h[8];
    for (int i = 0; i < 8; ++i) {
        h[i] = kSha256Init[i];
    }
    const size_t whole = size - size % 64;
    for (size_t offset = 0; offset < whole; offset += 64) {
        sha256_compress(h, data + offset);
    }
    uint8_t tail[128];
    const size_t blocks = build_tail<64, 8>(data, size, tail);
    for (size_t b = 0; b < blocks; ++b) {
        sha256_compress(h, tail + 64 * b);
    }
    secure_wipe(tail, sizeof(tail));
    Sha256Digest out;
    for (int i = 0; i < 8; ++i) {
        store_be32(&out[4 * i], h[i]);
    }
    secure_wipe(h, sizeof(h));
    return out;
}

Sha512Digest sha512(const uint8_t* data, size_t size)
{
    Sha512Stream stream;
    stream.update(data, size);
    return stream.finish();
}

Sha512Stream::Sha512Stream() : used_(0), total_(0)
{
    for (int i = 0; i < 8; ++i) {
        state_[i] = kSha512Init[i];
    }
    std::memset(buffer_, 0, sizeof(buffer_));
}

Sha512Stream::~Sha512Stream()
{
    secure_wipe(state_, sizeof(state_));
    secure_wipe(buffer_, sizeof(buffer_));
    used_ = 0;
    total_ = 0;
}

void Sha512Stream::update(const uint8_t* data, size_t size)
{
    if (size == 0) {
        return;
    }
    total_ += size;
    if (used_ > 0) {
        const size_t take = std::min(size, sizeof(buffer_) - used_);
        std::memcpy(buffer_ + used_, data, take);
        used_ += take;
        data += take;
        size -= take;
        if (used_ < sizeof(buffer_)) {
            return;
        }
        sha512_compress(state_, buffer_);
        used_ = 0;
    }
    while (size >= sizeof(buffer_)) {
        sha512_compress(state_, data);
        data += sizeof(buffer_);
        size -= sizeof(buffer_);
    }
    if (size > 0) {
        std::memcpy(buffer_, data, size);
        used_ = size;
    }
}

Sha512Digest Sha512Stream::finish()
{
    buffer_[used_++] = 0x80;
    if (used_ > 112) {
        std::memset(buffer_ + used_, 0, sizeof(buffer_) - used_);
        sha512_compress(state_, buffer_);
        used_ = 0;
    }
    std::memset(buffer_ + used_, 0, sizeof(buffer_) - used_);
    store_be64(buffer_ + 112, total_ >> 61);
    store_be64(buffer_ + 120, total_ << 3);
    sha512_compress(state_, buffer_);
    Sha512Digest out;
    for (int i = 0; i < 8; ++i) {
        store_be64(&out[8 * i], state_[i]);
    }
    secure_wipe(state_, sizeof(state_));
    secure_wipe(buffer_, sizeof(buffer_));
    used_ = 0;
    return out;
}

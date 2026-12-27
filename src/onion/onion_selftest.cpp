#include "onion_selftest.h"

#include <cstring>
#include <vector>

#include "../common/secure.h"
#include "../common/gpu_backend.h"
#include "../common/key_lanes.h"
#include "onion_host.h"

namespace {

struct Sha3Vector {
    char kind;
    size_t length;
    const char* digest;
};

const Sha3Vector kSha3Vectors[] = {
    {'c', 0, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"},
    {'a', 3, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
    {'f', 200, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"},
    {'c', 135, "fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2"},
    {'c', 136, "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"},
    {'c', 137, "ce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca"},
};

const char* const kKnownAddresses[] = {
    "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd",
    "sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd",
    "xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd",
};

struct StartVector {
    const char* scalar_hex;
    uint32_t thread;
    uint32_t offset;
    const char* address;
};

const StartVector kStartVectors[] = {
    {"90ddefe56f7b834de2da68e6c2e8b6511b18d79d2faa2af6c3e810b18c0ad36f", 5, 1, "6qidakakpe3mubcevg3qvmottefp2n5s4caxycgyyasnqkqawiooniid"},
    {"b856d13148943c1269fcf7f022e4c3c71ab164ed109f77dbe78808f46eafce44", 9, 514, "3gvypsktmbi2wy3fj2p2bhzxbcbnwyepo57aaxfok2jgl7clej5tb7ad"},
    {"78e4f647b521a234ead9d73abc230d2cfc7a42e7ee0dbc999164ad19b1668d60", 31, 770, "jbqufmey53lkpcvsmorjmzkmhwxt72lmmekjh5kbmfbynpt6nldah7ad"},
    {"b0d95471582cec7fcd2a02c98bb49e49841bffd901f417f7adc10b930b1ead7e", 17, 1026, "jsmfd6rmijh3xj22bifpfpyoayzagdpsihn4j7furg3rhx2aezoadjid"},
    {"3830d7a31cfc5fabe28f070dc2ab037fa2d7d3cfb58a8d09e4642de1f620346f", 40, 257, "ebbmrqq46kcoqiyz3ylbxf6nqdi4rjtdnuimangvnmb7d6ttdax5woid"},
};

constexpr const char* kRfcScalar = "307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f";
constexpr const char* kRfcPublic = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

struct Case {
    std::string pattern;
    bool expected;
    bool weak;
};

struct ParseCase {
    const char* pattern;
    bool valid;
};

const ParseCase kParseCases[] = {
    {"abc*", true},
    {"ABC*.onion", true},
    {"*aad", true},
    {"abc*xyzqd", true},
    {"*abd", false},
    {"*xyz", false},
    {"abc", false},
    {"a*b*c", false},
    {"0abc*", false},
    {"*d", false},
    {"", false},
};

bool fail(std::string& error, const std::string& message)
{
    error = message;
    return false;
}

std::string hex_lower(const uint8_t* data, size_t size)
{
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < size; ++i) {
        out.push_back(kDigits[data[i] >> 4]);
        out.push_back(kDigits[data[i] & 15]);
    }
    return out;
}

void hex_to_scalar(const char* hex, uint8_t out[32])
{
    for (int i = 0; i < 32; ++i) {
        uint32_t value = 0;
        for (int k = 0; k < 2; ++k) {
            const char c = hex[2 * i + k];
            value = value * 16 + static_cast<uint32_t>(c <= '9' ? c - '0' : c - 'a' + 10);
        }
        out[i] = static_cast<uint8_t>(value);
    }
}

std::vector<Case> make_cases(const std::string& address)
{
    std::string middle(kOnionLength, '*');
    middle.replace(20, 10, address, 20, 10);
    std::string checksum(kOnionLength, '*');
    checksum.replace(51, 5, address, 51, 5);
    std::string wrong = address;
    wrong[7] = wrong[7] == 'q' ? 'r' : 'q';
    return {
        {address, true, false},
        {address.substr(0, 9) + "*", true, false},
        {"*" + address.substr(47), true, false},
        {middle, true, false},
        {checksum, true, true},
        {wrong, false, false},
    };
}

bool check_primitives(std::string& error)
{
    for (const Sha3Vector& vector : kSha3Vectors) {
        std::vector<uint8_t> data(vector.length);
        for (size_t i = 0; i < vector.length; ++i) {
            data[i] = vector.kind == 'a' ? static_cast<uint8_t>("abc"[i]) : (vector.kind == 'f' ? 0xA3 : static_cast<uint8_t>(i));
        }
        uint8_t digest[32];
        sha3_256(data.data(), data.size(), digest);
        if (hex_lower(digest, sizeof(digest)) != vector.digest) {
            return fail(error, "SHA3-256 mismatch");
        }
    }

    F25519 x = f25519_from_u32(121666u);
    F25519 inverse;
    F25519 product;
    f25519_inv(&inverse, x);
    f25519_mul(&product, x, inverse);
    f25519_freeze(&product, product);
    F25519 minus_one;
    f25519_sub(&minus_one, f25519_from_u32(0u), f25519_from_u32(1u));
    f25519_freeze(&minus_one, minus_one);
    bool field_ok = product.v[0] == 1u && minus_one.v[0] == 0xFFFFFFECu && minus_one.v[7] == 0x7FFFFFFFu;
    for (int i = 1; i < 8; ++i) {
        field_ok = field_ok && product.v[i] == 0u;
    }
    for (int i = 1; i < 7; ++i) {
        field_ok = field_ok && minus_one.v[i] == 0xFFFFFFFFu;
    }
    if (!field_ok) {
        return fail(error, "field arithmetic mismatch");
    }

    uint8_t scalar[32];
    hex_to_scalar(kRfcScalar, scalar);
    Ed25519Public pub;
    if (!onion_public_from_scalar(scalar, pub) || hex_lower(pub.data(), pub.size()) != kRfcPublic) {
        return fail(error, "Ed25519 public key mismatch");
    }

    for (const char* name : kKnownAddresses) {
        Ed25519Public decoded;
        if (!onion_decode_address(name, decoded) || onion_address_text(decoded) != name) {
            return fail(error, std::string("onion address encoding mismatch for ") + name);
        }
        std::string altered = name;
        altered[3] = altered[3] == 'a' ? 'b' : 'a';
        if (onion_decode_address(altered, decoded)) {
            return fail(error, "an onion address with a wrong checksum was accepted");
        }
    }
    return true;
}

bool check_patterns(std::string& error)
{
    for (const ParseCase& test : kParseCases) {
        OnionPattern pattern;
        std::string ignored;
        if (parse_onion_pattern(test.pattern, pattern, ignored) != test.valid) {
            return fail(error, std::string("onion pattern parsing mismatch for '") + test.pattern + "'");
        }
    }
    OnionPattern prefix;
    OnionPattern suffix;
    std::string ignored;
    if (!parse_onion_pattern("abc*", prefix, ignored) || prefix.expected_work != 32768.0 || prefix.fixed_characters != 3 ||
        !parse_onion_pattern("*aad", suffix, ignored) || suffix.expected_work != 128.0 || suffix.fixed_characters != 2) {
        return fail(error, "onion pattern difficulty mismatch");
    }
    return true;
}

bool check_key_search(std::string& error)
{
    const uint32_t* table = onion_step_table().data();
    for (const StartVector& vector : kStartVectors) {
        uint8_t scalar[32];
        hex_to_scalar(vector.scalar_hex, scalar);
        uint8_t moved[32];
        std::memcpy(moved, scalar, sizeof(moved));
        onion_scalar_add(moved, vector.offset);
        Ed25519Public pub;
        if (!onion_public_from_scalar(moved, pub) || onion_address_text(pub) != vector.address) {
            return fail(error, std::string("onion address derivation mismatch for ") + vector.address);
        }
        uint32_t start[16];
        if (!onion_start_point(scalar, start)) {
            return fail(error, "invalid onion self-test start key");
        }
        for (const Case& test : make_cases(vector.address)) {
            OnionPattern pattern;
            if (!parse_onion_pattern(test.pattern, pattern, error)) {
                return false;
            }
            uint32_t point[16];
            std::memcpy(point, start, sizeof(point));
            const uint32_t expected = test.expected ? vector.offset : 0u;
            if (onion_key_thread(point, 2, table, pattern.target) != expected) {
                return fail(error, "incremental onion key search mismatch");
            }
        }
    }
    return true;
}

}

bool onion_cpu_self_test(std::string& error)
{
    return check_primitives(error) && check_patterns(error) && check_key_search(error);
}

bool onion_gpu_self_test(GpuBackend& gpu, unsigned threads, std::string& error)
{
    constexpr uint32_t kLanes = 64;
    std::vector<uint32_t> random_points(static_cast<size_t>(kLanes) * 16);
    parallel_lanes(kLanes, threads, [&](size_t t) {
        uint8_t scalar[32];
        do {
            onion_random_scalar(scalar);
        } while (!onion_start_point(scalar, &random_points[t * 16]));
        secure_wipe(scalar, sizeof(scalar));
    });
    for (const StartVector& vector : kStartVectors) {
        uint8_t scalar[32];
        hex_to_scalar(vector.scalar_hex, scalar);
        std::vector<uint32_t> points = random_points;
        std::vector<uint32_t> known(16);
        if (!onion_start_point(scalar, known.data())) {
            return fail(error, "invalid onion self-test start key");
        }
        std::memcpy(&points[static_cast<size_t>(vector.thread) * 16], known.data(), 16 * sizeof(uint32_t));
        for (const Case& test : make_cases(vector.address)) {
            OnionPattern pattern;
            if (!parse_onion_pattern(test.pattern, pattern, error)) {
                return false;
            }
            const uint32_t lanes = test.weak ? 1u : kLanes;
            const uint32_t known_lane = test.weak ? 0u : vector.thread;
            if (!gpu.load_keys(0, lanes, test.weak ? known.data() : points.data(), error)) {
                return false;
            }
            std::vector<uint32_t> steps;
            if (!gpu.run_keys(lanes, 2, pattern.target, steps, error)) {
                return false;
            }
            const uint32_t expected = test.expected ? vector.offset : 0u;
            for (uint32_t t = 0; t < lanes; ++t) {
                if (steps[t] != (t == known_lane ? expected : 0u)) {
                    return fail(error, "the GPU onion search kernel returned an unexpected result");
                }
            }
        }
    }
    return true;
}

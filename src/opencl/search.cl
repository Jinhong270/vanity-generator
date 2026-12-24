#if defined(VG_GPG)

__kernel void search(__global const uint* keys, uint first, ulong span, __constant const Sha1Target* target, __global uint* hits)
{
    const ulong begin = get_global_id(0) * (ulong)32;
    if (begin >= span) {
        return;
    }
    const uint key = (uint)get_global_id(1);
    uint words[kKeyWordCount];
    for (int i = 0; i < kKeyWordCount; ++i) {
        words[i] = keys[key * kKeyWordCount + i];
    }
    for (uint i = 0; i < 32 && begin + i < span; ++i) {
        const uint timestamp = first + (uint)begin + i;
        uint digest[5];
        sha1_key_digest(words, timestamp, digest);
        if (sha1_target_hit(digest, *target)) {
            const uint slot = atomic_inc(hits);
            if (slot < VG_MAX_HITS) {
                hits[1 + 2 * slot] = key;
                hits[2 + 2 * slot] = timestamp;
            }
        }
    }
}

#elif defined(VG_TON_MNEMONIC)

__kernel void search(__global const uchar* entropy, __constant const uint* table, __constant const TonTarget* target,
                     __global uchar* matches, __global const MnemonicParams* params, __global const char* words, uint stage,
                     __global TonSeedState* states, uint count)
{
    const size_t i = get_global_id(0);
    if (i < count) {
        matches[i] = ton_match_mnemonic(entropy, table, target, params, words, stage, states, i);
    }
}

__kernel void advance_seed(__global TonSeedState* states, uint rounds, uint count)
{
    const size_t i = get_global_id(0);
    if (i < count) {
        ton_seed_advance(states + i, rounds);
    }
}

#elif defined(VG_TON)

__kernel void search(__global const uchar* seeds, __constant const uint* table, __constant const TonTarget* target,
                     __global uchar* matches, uint count)
{
    const size_t i = get_global_id(0);
    if (i < count) {
        matches[i] = ton_match_seed(seeds + 32 * i, table, target);
    }
}

#elif defined(VG_SOL_MNEMONIC)

__kernel void search(__global const uchar* entropy, __constant const uint* table, __constant const SolTarget* target,
                     __global uchar* matches, __global const MnemonicParams* params, __global const char* words, uint count)
{
    const size_t i = get_global_id(0);
    if (i < count) {
        matches[i] = sol_match_mnemonic(entropy + i * params->entropy_len, table, target, params, words);
    }
}

#elif defined(VG_SOL)

__kernel void search(__global const uchar* seeds, __constant const uint* table, __constant const SolTarget* target,
                     __global uchar* matches, uint count)
{
    const size_t i = get_global_id(0);
    if (i < count) {
        matches[i] = sol_match_seed(seeds + 32 * i, table, target);
    }
}

#elif defined(VG_MNEMONIC)

__kernel void search(__global const uchar* entropy, __global const EthMnemonicParams* params, __global const char* words,
                     __global const Aff* table, __global uint* hits, uint count
#if defined(VG_TRON)
                     , __constant const TronTarget* target
#endif
)
{
    const uint i = (uint)get_global_id(0);
    if (i >= count) {
        return;
    }
    const uint length = params->entropy_len;
    uchar bytes[32];
    for (uint j = 0; j < length; ++j) {
        bytes[j] = entropy[i * length + j];
    }
    uint address[5];
#if defined(VG_TRON)
    const bool match = tron_mnemonic_address(bytes, *params, words, table, address) && address_hit(address, *target);
#else
    const bool match = eth_mnemonic_address(bytes, *params, words, table, address) && eth_target_hit(address, params->target);
#endif
    if (match) {
        const uint slot = atomic_inc(hits);
        if (slot < VG_MAX_HITS) {
            hits[1 + slot] = i;
        }
    }
}

#else

#if defined(VG_ONION)
typedef OnionTarget Target;
#endif

__kernel void search(__global uint* points, __global uint* steps, __global const uint* table, __constant const Target* target,
                     uint batches)
{
    const size_t lane = get_global_id(0);
    if (steps[lane] != 0) {
        return;
    }
#if defined(VG_ONION)
    steps[lane] = onion_key_thread(points + 16 * lane, batches, table, *target);
#else
    steps[lane] = eth_key_thread(points + 16 * lane, batches, table, *target);
#endif
}

#endif

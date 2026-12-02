# Security policy

## Scope

vanity-generator creates OpenPGP and Ethereum private keys, so its design is deliberately conservative. This project has not been independently audited. Review the source before using generated keys for anything important, and always verify a result with an independent tool before you trust it with funds (`tools/verify_eth.py` for Ethereum, GnuPG itself for OpenPGP).

## Design guarantees for both commands

- **Randomness.** Every secret starts from bytes taken directly from the operating system CSPRNG (`BCryptGenRandom` with the system preferred RNG on Windows, `getrandom` on Linux). The program aborts if the generator fails and refuses to start if two consecutive draws are identical or all zero. No pseudo random generator, user supplied seed, clock value or counter is used for key material. Where a private key must lie in a range (secp256k1), it is drawn again until it does (rejection sampling, no modulo bias).
- **No network access.** The program does not include or call any networking API, does not link any networking library and has no update check or telemetry that leaves the machine. The only operating system services it uses are the random generator, the console, files you name with `--output` or `--log`, the CUDA runtime, and, for the dashboard and the `monitor` command, the NVIDIA management library and optionally `nvidia-smi` (see "Dashboard and telemetry").
- **Memory hygiene.** Seeds, private keys, recovery phrases, expanded keys, nonces, serialized key packets and the passphrase are overwritten after use (best effort, as with any user-space program; copies inside the console buffers of the operating system cannot be wiped).
- **Result verification.** Every GPU hit is recomputed on the CPU before a key is written, and known-answer tests run at start-up.
- **Selection does not weaken keys.** The search only chooses among random keys, and an address or fingerprint pattern reveals nothing about a private key.

## Dashboard and telemetry

- **No secrets on the panel.** The dashboard only ever draws numbers and public values (speed, power, voltage, temperature, clocks, counters, and the public address or fingerprint of a match). Private keys, recovery phrases and passphrases are printed by the same code path as before, above the panel and straight to the console, or saved with `--output`. `--hide-secret` keeps them out of the console exactly as in version 1.0.0. The text that carries a secret is overwritten after it has been written, including the UTF-16 copy that the Windows console writer makes.
- **Telemetry is read-only.** Power, temperature, clocks, load and energy come from the NVIDIA management library (NVML), which ships with the driver. It is loaded at run time (on Windows with `LOAD_LIBRARY_SEARCH_SYSTEM32`, with the `NVSMI` folder of the Program Files directory as a fallback given by absolute path; on Linux `libnvidia-ml.so.1`), only query functions are called, and no key material is ever passed to it. If NVML is missing, the generators run without telemetry.
- **Voltage helper.** NVML has no voltage query, so the GPU voltage is read by running `nvidia-smi -q -d VOLTAGE -i <PCI bus id>` from the driver directory (`System32` or the `NVSMI` folder on Windows, `/usr/bin` and `/usr/local/bin` on Linux). The program is started by absolute path, never through a shell or the `PATH`, with fixed arguments and a validated hexadecimal bus ID, no input, an eight second time limit and at most 64 KB of output of which one number is parsed. It is started at most every three seconds and not at all after the driver has reported that it has no voltage. `--voltage off` disables it completely.
- **Telemetry log.** `--log` writes numbers only (speed, power, voltage, temperature, clocks, energy). It is created like `--output` (mode `0600` on POSIX systems, inherited permissions on Windows) and never contains key material.
- **Terminal input.** The dashboard reads single key presses (`1` `2` `3` `?` `p` `q`, `Tab`, arrows) from the console. Nothing else is read from it. Passphrase prompts are unchanged and happen before the dashboard starts.

## `gpg`

- **No private keys on the GPU.** The GPU receives public keys, creation times and the search pattern only. Seeds stay in CPU memory and are wiped after each batch is processed.
- **Independent keys.** Keys are never derived from one another, which avoids the weak-seed and incremental-key design flaws that made earlier vanity address generators exploitable.
- **Side channels.** The fixed-base scalar multiplication selects table entries without secret-dependent addressing, and the scalar reduction is branch-free.
- **Self-test.** A known-answer test runs on the GPU at start-up.

## `eth`

### Randomness and the Profanity flaw

The Profanity vanity address generator derived its private keys from a 32-bit seed, so an attacker could enumerate all of them and recover the private key of any address it had produced. vanity-generator has no such seed. Key mode draws 256 bits for every start key and mnemonic mode draws 128 or 256 bits for every candidate, all directly from the operating system CSPRNG.

### Key mode

- Every GPU search lane starts from its own fresh private key, drawn from the CSPRNG (512 lanes per GPU multiprocessor, so tens of thousands of independent keys at start-up). The CPU computes the matching public points and hands only those to the GPU.
- Inside a lane the candidates are `start + 1`, `start + 2`, ... : one elliptic curve point addition and one Keccak-256 per candidate, which is what makes this mode fast. Because the start of a lane is a uniformly random 256-bit key, the key of a match is essentially uniformly distributed among all keys with a matching address. The address reveals nothing about the start of its lane, and a key reveals nothing about any key outside its lane.
- A lane stops at its first match. The program then reports it and replaces the lane with a new one that has a new independent start key, so at most one match is reported per start key. Two reported keys are therefore never related by a small offset, and the disclosure of one key never helps to find another.
- Private keys never leave the CPU: the GPU only ever holds public points, the pattern and a table of the multiples `1*G ... 128*G`. The private key of a match is computed on the CPU as `start + offset (mod n)`, its address is recomputed from scratch with a different code path (full fixed-base multiplication) and compared with the pattern before anything is printed.
- Wrap-around (`start + offset >= n`) is handled by the modular addition; the chance of a lane hitting the point at infinity is about 2^-250 and only wastes work.

### Mnemonic mode

- Every candidate is a fresh random 128-bit or 256-bit entropy value turned into a BIP39 phrase (12 or 24 words), expanded with PBKDF2-HMAC-SHA512 (2048 iterations, salt `"mnemonic" + passphrase`) and derived with BIP32 at `m/44'/60'/0'/0/0`. All candidates are independent of each other.
- A 12-word phrase carries 128 bits of entropy, a 24-word phrase 256 bits. Choose 24 words if you want the same strength as a private key.
- This mode necessarily gives the GPU secrets: the entropy of every candidate and the HMAC salt blocks, which contain the passphrase. The program zeroes its device buffer for the entropy before releasing it, but intermediate values inside the kernel (local memory and registers) are not scrubbed and the GPU driver decides when device memory is reused. Run the program on a machine you trust.
- Every GPU hit is recomputed on the CPU from the entropy (phrase, seed, key, address) and compared with the pattern before it is printed. The phrase, the private key and the address that are printed come from that one CPU derivation.
- The BIP39 passphrase is limited to printable ASCII (at most 255 characters): other text would need Unicode NFKD normalization, which is not implemented. It is never written to the output file. A passphrase given with `--passphrase` can be seen in your shell history and in the process list; use `--ask-passphrase` instead.

### Case-sensitive matching

With `--case-sensitive` the GPU first compares the digits as usual and only for the rare candidates whose digits already match it computes the EIP-55 checksum (one extra Keccak-256 over the 40 lowercase hex characters) and compares the case of the pattern letters. Every result is then checked again on the CPU against the checksum address produced by a separate implementation before it is printed. The case check only filters candidates, so it does not change how keys are generated.

### Self-tests

At every start the `eth` generator verifies the SHA-2 primitives against an independent implementation, checks Keccak-256, the secp256k1 address derivation (private keys 1 and 2 and the well-known development keys), the EIP-55 checksum casing (including positive and negative case-sensitive matching), and the complete recovery phrase pipeline with public and fixed vectors (for example `abandon ... about` giving `0x9858EfFD232B4033E47d90003D41EC34EcaEda94`, 12 and 24 word phrases, short and long passphrases). It then runs known vectors, including case-sensitive ones that must match and ones that must not, through the GPU kernel of the selected mode. The embedded BIP39 word list is checked against the SHA-256 digest of the official list. If any check fails the program stops.

### Side channels

The CPU fixed-base multiplication uses complete addition formulas (no special cases that depend on the secret), constant-time table selection and a fixed inversion chain, and the field and scalar arithmetic have no secret-dependent branches or memory indices by design. This has not been verified at the machine-code level. The program is not designed to resist an attacker who can run code on the same machine.

## Things to be aware of

- The exported OpenPGP private key block is **not passphrase protected**. Import it into GnuPG (which asks for a passphrase), then delete the file. `--output` creates files with mode `0600` on POSIX systems; on Windows the file inherits the permissions of its folder. Use `--hide-secret` to keep secrets out of the console and its scrollback.
- The files written by `eth --output` contain private keys and recovery phrases in clear text. Move them into your wallet, then delete them securely, and never commit them to Git (`*.secret`, `*.asc` and `*.gpg` are in `.gitignore`).
- The creation time of a vanity OpenPGP key is chosen by the search and may be far in the past. That is harmless for security, but it is visible to everyone who sees the key.
- Not every wallet supports a BIP39 passphrase, and a wallet that ignores it shows a different, empty account. Test the complete restore procedure with a small amount before you rely on a passphrase.
- Keys that are printed to the console stay in the scrollback of the terminal, also with the dashboard. Use `--output` with `--hide-secret` if that matters to you.
- The program cannot protect against malware or a compromised operating system on the machine that runs it. Generate important keys on a trusted, offline machine, build the program from source yourself, and verify results independently.

## Reporting a vulnerability

Please report vulnerabilities privately with the "Report a vulnerability" button on the Security tab of this repository instead of opening a public issue.

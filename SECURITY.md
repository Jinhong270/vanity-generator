# Security policy

## Scope

vanity-generator creates OpenPGP, Ethereum, TRON, Solana, TON and Tor onion service private keys, so its design is deliberately conservative. This project has not been independently audited. Review the source before using generated keys for anything important, and always verify a result with an independent tool before you trust it with funds (`tools/verify_eth.py` for Ethereum, `tools/verify_tron.py` for TRON, `tools/verify_solana.py` for Solana, `tools/verify_ton.py` for TON, `tools/verify_onion.py` and Tor itself for onion services, GnuPG itself for OpenPGP).

## Offline checks and benchmarks

`verify` recomputes addresses locally with the generator's CPU routines. Use the separate Python tools for an independent implementation. Keep private keys and phrases out of arguments. Input at the prompt is hidden by default. `--visible` echoes interactive input and `--show-key` prints the derived Ethereum or TRON private key. Both can expose secrets in the terminal.

`--benchmark` and `-b` run fixed workloads in private temporary directories. Latency tests export disposable keys. Normal completion removes these files and the temporary OpenCL cache. A forced shutdown can leave `vg-benchmark-*` directories in the system temporary folder. Only supply trusted executables for comparison, as both run under your account.

## Design guarantees for all commands

- **Randomness.** Every secret starts from bytes taken directly from the operating system CSPRNG (`BCryptGenRandom` with the system preferred RNG on Windows, `getrandom` on Linux). The program exits immediately, without a crash report, if the generator fails and refuses to start if two consecutive draws are identical or all zero. No pseudo random generator, user supplied seed, clock value or counter is used for key material. Where a private key must lie in a range (secp256k1), it is drawn again until it does (rejection sampling, no modulo bias).
- **No network access.** The program does not include or call any networking API, does not link any networking library and has no update check or telemetry that leaves the machine. GPU selection uses the local CUDA runtime, the system OpenCL loader and, when needed, Windows DXGI or Linux PCI device information. The dashboard can also read NVML and run `nvidia-smi` (see "Dashboard and telemetry").
- **Memory hygiene.** Secrets are kept in locked, wipe-on-free memory and are overwritten after use, including the copies that temporary strings, growing containers and dead stack frames would otherwise leave behind. See "Memory handling" below for what is done and what cannot be done.
- **Result verification.** Every GPU hit is recomputed on the CPU before a key is written. Both backends run the same known-answer tests at startup. `--opencl --force` only changes backend selection. A failed self-test stops the search.
- **OpenCL kernel cache.** The program loads `OpenCL.dll` from the Windows system directory or `libOpenCL.so.1` through the Linux dynamic loader. Before uploading candidate data, it compiles embedded source or loads a cached program from `./kernels/`. It checks ownership, permissions, link count and a SHA-256 digest bound to the source, build options, platform, device and driver. Failed checks or driver rejection trigger a rebuild from source. The same startup tests run on cache hits.
  - Windows protects the digest with [DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) for the current account.
  - Linux opens a private directory (mode `0700`), reads and writes single-link files (mode `0600`) relative to its open descriptor and publishes completed entries by atomic rename. The checksum detects corruption. Anyone who can replace both the binary and checksum can modify the cached code. Use a trusted working directory and keep the cache local to your account.
- **Selection does not weaken keys.** The search only chooses among random keys, and an address or fingerprint pattern reveals nothing about a private key.

## Memory handling

### What the program does

- **Wipe on free.** Every buffer that can hold a secret (seeds, private keys, recovery phrases, passphrases, expanded keys, nonces, serialized key packets, armored private keys, and the text that is printed or written to `--output`) is a `SecureBytes` or `SecureString`: a standard container with an allocator that overwrites the memory with the operating system's non-elidable zeroing primitive (`SecureZeroMemory` on Windows, a `memset` through a volatile function pointer on Linux) before it is released. Growing a container, building a string from temporaries or leaving a function early can therefore no longer leave a readable copy in freed heap memory. Version 1.1.0 wiped the final buffer but not the intermediate copies; those are what this release removes.
- **Hashing without copies.** SHA-1, SHA-256 and SHA-512 no longer copy their input into a padded heap buffer. SHA-512, which hashes Ed25519 seeds and nonce material, uses a streaming context that wipes itself.
- **Locked pages.** Secure buffers get their own pages, and those pages are locked in physical memory (`VirtualLock` on Windows, `mlock` on Linux), so they are not written to the page file or swap while the program runs. On Windows the working-set quota is raised when it is too small. If the system refuses, the program keeps running, still wipes everything, and tells you with a note in the Search view and a warning.
- **Stack scrubbing.** After every routine that handles key material (scalar multiplication, BIP32 derivation, signing, address derivation, result printing, passphrase input) a region of 32 KB of dead stack below the caller is overwritten, which removes the local arrays and temporaries of the finished call chain.
- **Unbuffered output.** Results are written with `WriteFile`/`WriteConsoleW` or `write`, never through the buffered streams of the C runtime, so no copy stays in a stdio buffer. The console writer wipes its UTF-16 copy.
- **Passphrase input.** With `--ask-passphrase`, the BIP39 passphrase or TON password is read without echo directly into secure memory, with no iostream buffer. Windows reads individual console keys. Linux saves the terminal settings and restores them on completion or interruption by Ctrl+C.
- **Command line.** The value of `--passphrase` is moved into secure memory at once and every copy the program made of it is wiped, including the `argv` strings. The operating system and your shell keep their own copy of the command line (see below); `--ask-passphrase` avoids that.
- **GPU memory.** For Ethereum and TRON key mode, `gpg` and `onion`, the GPU receives public points or public keys. Solana and TON key modes send independent Ed25519 seeds to the GPU. During long key searches the CPU can fill a second secure buffer with fresh random seeds while the GPU processes the current batch. Both buffers are wiped, including any unused prefetched seeds. Mnemonic modes send entropy and padded parameters containing any BIP39 passphrase or native TON password. Native TON also keeps intermediate PBKDF2 results on the device between kernel launches. After each batch both backends clear those results and the seed or entropy buffer. OpenCL clears the parameter buffer in the same queue before reading results and zeroes all program-owned buffers before release. It reports a warning if cleanup fails. CUDA additionally attempts to overwrite free video memory after Solana, TON and mnemonic searches, leaving a reserve of at least 512 MB or 10 %. `--no-gpu-sweep` skips that CUDA step. OpenCL has no equivalent free-memory sweep in this program.
- **No crash reports.** On Windows the crash dialog and the error-reporting hook are switched off for the process and `abort()` no longer raises a fast-fail report, so an ordinary crash does not hand a memory dump of the secrets to Windows Error Reporting (best effort; a dump that someone takes on purpose is not prevented). On Linux core dumps are disabled, the process is marked non-dumpable, and secure pages are excluded from dumps.
- **Output files.** Use a trusted local directory whose parent folders are under your control. New files use mode `0600` on Linux and a current-user-only access list on Windows. The program checks the open file before writing. It refuses shared permissions, other owners, non-regular files, multiple hard links and a final path component that is a symbolic link or Windows reparse point. It leaves existing permissions unchanged. Use separate paths for `--output`, `--keypair` and `--log`.
- **Write failures.** An export error stops the search with a nonzero exit code. The failed result is never printed or counted. A failed write or flush can leave a partial file, and an earlier export to another file may have succeeded. Verify saved files before use. A telemetry write error disables the log and prints a warning.

### What cannot be done

- **Hibernation and full memory dumps.** Locked pages stay out of the page file but are part of the hibernation file and of a full memory dump that someone with administrator rights takes. Use full-disk encryption (for example BitLocker) and turn hibernation off for sensitive work.
- **Someone who can read the process.** An administrator, a debugger or a kernel driver can read the memory of a running process. Wiping shortens the time a secret exists; it does not defend against an attacker who is already on the machine.
- **Console and terminal buffers.** A result that is printed to the console stays in the scrollback of the console or terminal (and of tmux, screen, remote sessions and recording tools). Use `--output <file> --hide-secret` to keep secrets off the screen.
- **The command line.** The operating system keeps the command line of a running process where tools such as Process Explorer can read it, and shells, audit logs and endpoint monitoring record it. Anything you type after `--passphrase` is exposed there. Use `--ask-passphrase`.
- **Driver internals.** CUDA and OpenCL drivers may keep copies of arguments, uploads and intermediate data in memory the application cannot reach. The CUDA memory sweep is best effort. Neither backend guarantees erasure of registers, kernel scratch space or driver-managed copies.
- **Machine-code level.** Wiping is done with the primitives that the platform recommends, but this has not been verified in the generated machine code of every compiler version, and values held in processor registers cannot be wiped.
- **Python.** `tools/verify_eth.py` is a Python script and Python cannot wipe its memory. Run it on an offline machine and close the terminal afterwards. It does not print a derived private key unless you ask for it with `--show-key`.

### How it was checked

The memory handling was checked by running complete searches (Ethereum key mode, Ethereum mnemonic mode with a passphrase on the command line, and OpenPGP) with the GPU back end replaced by a CPU stand-in on Linux, capturing the secrets that the program printed, and then scanning every writable region of the finished process for them. Handling a result the way version 1.1.0 did left four readable copies of the private key and at least two of the recovery phrase in freed heap memory, and reading the passphrase through `std::cin` left one copy of it; version 1.2.0 leaves none of them. That test needs a CPU build and is not part of the repository; the Windows, CUDA and OpenCL paths have functional startup tests. The scan did not cover these paths.

## Dashboard and telemetry

- **No secrets on the panel.** The dashboard draws hardware statistics and public values such as an address or fingerprint. Use `--hide-secret` to keep private keys and recovery phrases out of console output. The program never prints the passphrase. If a save failed in an earlier release, check whether the terminal or a captured log recorded the secret. Treat any key exposed to others as compromised.
- **Telemetry is read-only.** Power, temperature, clocks, load and energy come from the NVIDIA management library (NVML), which ships with the driver. It is loaded at run time (on Windows with `LOAD_LIBRARY_SEARCH_SYSTEM32`, with the `NVSMI` folder of the Program Files directory as a fallback given by absolute path; on Linux `libnvidia-ml.so.1`), only query functions are called, and no key material is ever passed to it. OpenCL searches only query NVML for an NVIDIA device matched by PCI bus ID. If NVML is missing or the device cannot be matched, the search continues without those sensors.
- **Voltage helper.** NVML has no voltage query, so the GPU voltage is read by running `nvidia-smi -q -d VOLTAGE -i <device>`. The program checks `System32` and the `NVSMI` folder on Windows and `/usr/bin`, `/usr/local/bin`, `/bin` and `/usr/lib/wsl/lib` on Linux. It starts the helper by absolute path with a validated PCI bus ID or numeric index, without a shell or input. Each call has an eight-second time limit and a 64 KiB output limit. It runs at most once every three seconds and stops if the driver reports no voltage. `--voltage off` disables it completely.
- **Telemetry log.** `--log` writes numbers only (speed, power, voltage, temperature, clocks, energy). It is created like `--output` (private to your user, see above) and never contains key material.
- **Terminal input.** The dashboard reads single key presses (`1` `2` `3` `h` `p` `q`, `Tab`, arrows) from the console. Nothing else is read from it. Passphrase prompts are unchanged in behaviour and happen before the dashboard starts.

## `gpg`

- **No private keys on the GPU.** The GPU receives public keys, creation times and the search pattern only. Seeds stay in locked CPU memory and are wiped after each batch is processed.
- **Independent keys.** Each Ed25519 key is randomly generated. From v1.7.1 onward, only the first verified match for each key is exported. Earlier versions could export the same key under different fingerprints during a single `--count` run. Compare the public keys or GnuPG keygrips of older batch results before treating them as independent.
- **Side channels.** The fixed-base scalar multiplication selects table entries without secret-dependent addressing, and the scalar reduction is branch-free.
- **Self-test.** A known-answer test runs on the GPU at start-up.

## `eth`

### Randomness and the Profanity flaw

The Profanity vanity address generator derived its private keys from a 32-bit seed, so an attacker could enumerate all of them and recover the private key of any address it had produced. vanity-generator has no such seed. Key mode draws 256 bits for every start key and mnemonic mode draws 128 or 256 bits for every candidate, all directly from the operating system CSPRNG.

### Key mode

- Every GPU search lane starts from its own fresh private key, drawn from the CSPRNG. The lane count depends on the device and the estimated search size. Short searches use fewer independent start keys. The CPU computes the matching public points and hands only those to the GPU.
- Inside a lane the candidates are `start + 1`, `start + 2`, ... : one elliptic curve point addition and one Keccak-256 per candidate, which is what makes this mode fast. Because the start of a lane is a uniformly random 256-bit key, the key of a match is essentially uniformly distributed among all keys with a matching address. The address reveals nothing about the start of its lane, and a key reveals nothing about any key outside its lane.
- A lane stops at its first match. The program then reports it and replaces the lane with a new one that has a new independent start key, so at most one match is reported per start key. Two reported keys are therefore never related by a small offset, and the disclosure of one key never helps to find another.
- Private keys stay on the CPU. The GPU receives public points, the pattern and a table of multiples from `1*G` through `256*G`. The private key of a match is computed on the CPU as `start + offset (mod n)`, its address is recomputed from scratch with a different code path (full fixed-base multiplication) and compared with the pattern before anything is printed. The start keys of all lanes are kept in locked, wipe-on-free memory.
- Wrap-around (`start + offset >= n`) is handled by the modular addition; the chance of a lane hitting the point at infinity is about 2^-250 and only wastes work.

### Mnemonic mode

- Every candidate is a fresh random 128-bit or 256-bit entropy value turned into a BIP39 phrase (12 or 24 words), expanded with PBKDF2-HMAC-SHA512 (2048 iterations, salt `"mnemonic" + passphrase`) and derived with BIP32 at `m/44'/60'/0'/0/0`. All candidates are independent of each other.
- A 12-word phrase carries 128 bits of entropy, a 24-word phrase 256 bits. Choose 24 words if you want the same strength as a private key.
- This mode gives the GPU the entropy of every candidate and the HMAC salt blocks, which contain the passphrase. Both backends clear the entropy buffer after every batch. Drivers can retain copies even after the program releases its buffers. See "Memory handling" for the differences between CUDA and OpenCL. Run mnemonic searches only on a machine and driver you trust.
- Every GPU hit is recomputed on the CPU from the entropy (phrase, seed, key, address) and compared with the pattern before it is printed. The phrase, the private key and the address that are printed come from that one CPU derivation.
- The BIP39 passphrase is limited to printable ASCII (at most 255 characters): other text would need Unicode NFKD normalization, which is not implemented. It is never written to the output file. A passphrase given with `--passphrase` can be seen in your shell history and in the process list; use `--ask-passphrase` instead.

### Case-sensitive matching

With `--case-sensitive` the GPU first compares the digits as usual and only for the rare candidates whose digits already match it computes the EIP-55 checksum (one extra Keccak-256 over the 40 lowercase hex characters) and compares the case of the pattern letters. Every result is then checked again on the CPU against the checksum address produced by a separate implementation before it is printed. The case check only filters candidates, so it does not change how keys are generated.

### Self-tests

At every start the `eth` generator verifies the SHA-2 primitives against an independent implementation, checks Keccak-256, the secp256k1 address derivation (private keys 1 and 2 and the well-known development keys), the EIP-55 checksum casing (including positive and negative case-sensitive matching), and the complete recovery phrase pipeline with public and fixed vectors (for example `abandon ... about` giving `0x9858EfFD232B4033E47d90003D41EC34EcaEda94`, 12 and 24 word phrases, short and long passphrases). It then runs known vectors, including case-sensitive ones that must match and ones that must not, through the GPU kernel of the selected mode. The embedded BIP39 word list is checked against the SHA-256 digest of the official list. If any check fails the program stops.

### Side channels

The CPU fixed-base multiplication uses complete addition formulas (no special cases that depend on the secret), constant-time table selection and a fixed inversion chain, and the field and scalar arithmetic have no secret-dependent branches or memory indices by design. This has not been verified at the machine-code level. The program is not designed to resist an attacker who can run code on the same machine.

## `sol` and `solana`

- In key mode the operating system generates a fresh 32-byte seed for each candidate. The GPU derives the Ed25519 public key and matches its Base58 address. Run this command only on a trusted machine and driver. Driver-managed copies of seeds can survive buffer cleanup.
- In mnemonic mode, the operating system supplies 16 or 32 fresh bytes per candidate for an English 12- or 24-word BIP39 phrase. PBKDF2-HMAC-SHA512 with 2048 iterations produces the 64-byte BIP39 seed. SLIP-0010 derives the signing seed at `m/44'/501'/0'/0'`. The GPU receives the entropy and padded salt including any passphrase. Both backends clear those buffers after each batch.
- Mnemonic startup tests exercise both word counts, an empty passphrase, a short passphrase and the 255-character limit on the CPU and GPU. The embedded word list is checked before use. Text exports contain the phrase and the private key. Keep the optional passphrase separately. It affects derivation and provides no encryption for the exported key.
- Key mode CPU and GPU startup tests check public vectors including RFC 8032, 43- and 44-character addresses, a leading zero byte and matching with and without case folding. The CPU recomputes each result from the original seed and checks the text before writing it.
- The JSON file and the Base58 private key both contain the seed and public key in plaintext. Use `--hide-secret` to suppress console secrets. A save failure stops the search. The `--keypair` option creates a new file exclusively, while `--output` can append to an existing private file. Keep secret files separate from telemetry logs.
- The offline [verifier](tools/verify_solana.py) checks the phrase, derivation path, keypair and address independently when a phrase is present. It also verifies key-only text and JSON exports. Python cannot reliably erase key material from memory.

## `ton`

- Key mode draws an independent 32-byte Ed25519 seed from the operating system for every candidate. V5R1 and V4R2 use their standard contract code hashes, depths and wallet IDs on workchain 0. The CPU recomputes each hit from the original seed or phrase, hashes the data cell and `StateInit`, and checks the complete friendly address before saving it.
- Native [TON mnemonics](https://docs.ton.org/contracts/standard/wallets/mnemonics) use 33 random bytes for 24 independent 11-bit word indices. The GPU filters phrases with the TON seed checks. Password-enabled phrases must also carry the password marker and fail the basic check without the password. The final seed uses PBKDF2-HMAC-SHA512 with 100,000 iterations. The CPU repeats the checks and derivation for every exported phrase.
- BIP39 mode uses 128 or 256 random bits, the BIP39 checksum and SLIP-0010 at `m/44'/607'/0'`. A different scheme, passphrase, network or wallet version can produce a different address. Verify recovery with compatible software before relying on a wallet.
- Each text record and JSON keypair contains the full Ed25519 signing key in plaintext. A password protects recovery from the words alone. Anyone with the exported private key can sign without the password. Keep exports separate from telemetry and prefer `--ask-passphrase` over a command-line password.
- The [offline verifier](tools/verify_ton.py) recomputes the address, keypair and any saved phrase. Python cannot reliably erase these values from memory. The GPU sees sensitive data in both modes. Use a trusted machine and drivers.

## `onion`

- **No private keys on the GPU.** The GPU receives public points (the start point of every lane and a table of 257 multiples of the Ed25519 base point), the pattern and the checksum filter only. The private scalars of the lanes stay in locked, wipe-on-free CPU memory.
- **Independent keys.** Every lane starts from its own fresh random clamped Ed25519 scalar, drawn from the CSPRNG. The lane count depends on the device and the estimated search size. Inside a lane the candidates are `a0 + 8`, `a0 + 16`, ... : the scalars stay valid clamped scalars, and the GPU adds one multiple of `8 * B` per candidate. A lane stops at its first match, the program saves the key and replaces the lane with a new one that has a new independent start scalar. At most one key is saved per start scalar, so two saved keys are never related by a small offset, and the disclosure of one key never helps to find another. The program checks that the scalar of a hit is still clamped (no wrap-around) before it is used.
- **Fresh signing nonce prefix.** The expanded secret key that Tor stores has two halves: the clamped scalar and a 32 byte prefix that Ed25519 hashes with every message to derive its signing nonces. The prefix is drawn from the CSPRNG for every saved key and is never shared between keys. Keys that shared a prefix and had related scalars could let an attacker who sees signatures of both keys solve for the scalars.
- **Result verification.** Every GPU hit is turned into a private scalar on the CPU (start scalar plus the offset). The public key is recomputed from that scalar with the Ed25519 implementation of the `gpg` command, which shares no code with the field arithmetic of the GPU kernel. The address is built with a separate byte-wise SHA3-256 and base32 encoder and compared with the pattern character by character before anything is saved. A result that fails this check is discarded with a warning.
- **Self-tests.** At every start the program runs known-answer tests on the CPU and then through the real GPU kernel: SHA3-256 vectors (including the block boundaries), the RFC 8032 Ed25519 public key, real v3 onion addresses (and a wrong checksum that must be rejected), pattern parsing and difficulty, and the incremental search with known start scalars for full, prefix, suffix, middle and checksum-only patterns, plus a wrong pattern that must not match. If any check fails the program stops.
- **Side channels.** The CPU computes the start point of every lane with the fixed-base multiplication of `src/gpg/ed25519.cpp` (constant-time table selection, no secret-dependent branches or addresses). The GPU kernel only handles public points. This has not been verified at the machine-code level. The program is not designed to resist an attacker who can run code on the same machine.
- **Output.** Each match is written to its own directory (`<address>.onion`, mode `0700` on Linux, a current-user-only access list on Windows) with `hs_ed25519_secret_key`, `hs_ed25519_public_key` and `hostname` (mode `0600` on Linux). The match directory and all three files must be new. The secret key is stored in clear text in Tor's format and never printed to the console. The program checks write access with a new, randomly named file before the search starts.
- **Compatibility.** The result was checked with Tor 0.4.9: Tor loaded the folders unchanged, and with only `hs_ed25519_secret_key` present it recomputed the same `hostname` and a byte-identical `hs_ed25519_public_key`.

## Things to be aware of

- The exported OpenPGP private key block is **not passphrase protected**. Import it into GnuPG (which asks for a passphrase), then delete the file. Use `--hide-secret` to keep secrets out of the console and its scrollback.
- The files written by `eth --output` contain private keys and recovery phrases in clear text. Move them into your wallet, then delete them securely, and never commit them to Git (`*.secret`, `*.asc` and `*.gpg` are in `.gitignore`).
- The `hs_ed25519_secret_key` files written by `onion` contain the secret key of the onion service in clear text, and an onion key has no recovery phrase. Copy the folder to your Tor service, keep an encrypted backup, and never commit it to Git (`onion-keys/`, `*.onion/` and `hs_ed25519_secret_key` are in `.gitignore`).
- A vanity prefix is not a proof of identity. Anyone can generate another address with the same first characters, and the cost grows only by a factor of 32 per character for an onion address. Always compare the complete address.
- The creation time of a vanity OpenPGP key is chosen by the search and may be far in the past. That is harmless for security, but it is visible to everyone who sees the key.
- Not every wallet supports a BIP39 passphrase, and a wallet that ignores it shows a different, empty account. Test the complete restore procedure with a small amount before you rely on a passphrase.
- Keys that are printed to the console stay in the scrollback of the terminal, also with the dashboard. Use `--output` with `--hide-secret` if that matters to you.
- The program cannot protect against malware or a compromised operating system on the machine that runs it. Generate important keys on a trusted, offline machine, build the program from source yourself, and verify results independently.

## Reporting a vulnerability

Please report vulnerabilities privately with the "Report a vulnerability" button on the Security tab of this repository instead of opening a public issue.

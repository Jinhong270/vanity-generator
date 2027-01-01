# Changelog

All notable changes to this project are listed here. The project follows [Semantic Versioning](https://semver.org/).
`vanity-generator --version` prints the version of the binary.

## 1.8.0 - 2027-01-01

### Added

- A [Linux x64 release](https://github.com/Jinhong270/vanity-generator/releases/tag/v1.8.0) alongside the Windows x64 ZIP. Both include CUDA, OpenCL, all six generators, offline verification, GPU monitoring and benchmarks.
- A [Linux CMake build](README.md#linux) with embedded OpenCL sources and optional CUDA. The Linux binary loads the OpenCL driver at runtime and stores compiled kernels in a private `./kernels/` directory.
- Linux benchmarks support executable paths without a file extension. Each build runs in its own temporary directory.

### Fixed

- Linux restores terminal echo when a hidden input prompt is interrupted. Command-line regression tests cover the prompt, offline verification, device listing and benchmark cleanup.
- OpenCL kernels keep masks, shifts and length calculations within 64 bits on compilers that treat `unsigned long long` as a 128-bit type.

## 1.7.4 - 2026-12-27

### Performance

- Solana and TON keypair searches process up to eight independent seeds per GPU thread and share the conversion of the resulting points to public keys.
- Ethereum and TRON process 256 candidates per batch. Tor onion searches process 513. CPU startup checks can run while the GPU initializes.
- Longer native TON searches without a password can process more valid phrases per batch on NVIDIA GPUs. The program still checks every exported result on the CPU.

Solana keypair throughput rose by 16.3% on CUDA and 27.2% on OpenCL. TON keypair throughput rose by 18.5% on CUDA and 22.8% on OpenCL. See the [measurements and test conditions](https://github.com/Jinhong270/vanity-generator/releases/tag/v1.7.4).

## 1.7.3 - 2026-12-26

### Added

- [Offline verification](README.md#offline-verification) with `verify eth`, `verify tron`, `verify sol`, `verify ton` and `verify onion`. Check a private key or recovery phrase at a hidden prompt, a saved wallet export or a Tor service folder. Use `--expect` to compare one complete address.
- [GPU benchmarks](README.md#gpu-benchmarks) with `--benchmark` or `-b`. Run all 12 workloads or select individual cases, repeat runs, compare two builds and export CSV. The six basic commands also support end-to-end latency tests.
- Both features run from the Windows executable without Python. The bundled Python scripts remain available for independent verification and comparisons.

## 1.7.2 - 2026-12-26

### Added

- OpenCL searches save compiled kernels in `./kernels/` under the current working directory and reuse them on later runs with the same source, build options, device and driver. The startup message reports when a cached kernel loads.
- Each cache entry has a checksum protected by the current Windows account. Invalid or incompatible entries trigger a rebuild from the embedded source. Searches still run if caching is unavailable, and all startup self-tests remain enabled.

## 1.7.1 - 2026-12-24

### Security

- Ethereum, TRON, OpenPGP and onion searches now stop on a failed export without printing the secret or counting the unsaved result.
- OpenPGP exports each generated key at most once per search, even when several creation times match. Earlier multi-result exports could contain the same key under different fingerprints.
- Private files require a single regular file owned by the current user with private permissions. Output and telemetry paths must be separate. Onion exports create each file exclusively and leave existing `.write-test` files untouched.
- Interactive passphrase prompts stop if echo cannot be disabled. The CLI rejects ambiguous output and passphrase options and avoids repeating an inline passphrase in errors.
- Ethereum and TRON use wipe-on-free memory for mnemonic parameters. CUDA clears the entropy and parameter buffers after each batch, including on error paths, and reports cleanup failures.
- GPU monitoring restricts helper paths and handle inheritance on Windows and enforces time and output limits on both platforms.

## 1.7.0 - 2026-12-24

### Added

- [TON wallet generation](TON.md) on CUDA and OpenCL with V5R1 and V4R2, mainnet and testnet, bounceable and non-bounceable addresses, raw addresses and Base64url pattern matching.
- Random Ed25519 keys, 24-word native TON recovery phrases and 12- or 24-word BIP39 phrases at `m/44'/607'/0'`. Both mnemonic schemes support an optional password.
- Text and JSON exports, startup vectors, CPU verification of every exported wallet, an [offline verifier](tools/verify_ton.py) and end-to-end tests.
- `--threads` controls CPU verification of batch matches for TON and Solana. Output stays in match order.

### Performance

- CUDA and OpenCL process more addresses per second in key and BIP39 searches. Short Ethereum, TRON and onion searches also finish sooner.
- OpenCL improves sustained OpenPGP and native TON throughput. Short OpenPGP searches finish sooner on CUDA.
- Added a comparison tool for throughput and end-to-end timing. See the [measured results](https://github.com/Jinhong270/vanity-generator/blob/v1.7.0/README.md#measured-performance) for the differences between modes.

## 1.6.0 - 2026-12-22

### Added

- [Solana](SOLANA.md) address generation with `sol` and `solana` on CUDA and OpenCL. Generate a random keypair or match a prefix, middle, suffix or wildcard pattern against the full Base58 address.
- [Mnemonic mode](SOLANA.md#recovery-phrases) supports 12 or 24 English BIP39 words, an optional passphrase and SLIP-0010 derivation at `m/44'/501'/0'/0'`. Key mode remains the default.
- `--keypair` creates a Solana CLI JSON file. `--output` appends Base58 keypairs and any recovery phrases. Mnemonic mode can export both formats for the same match. Use `--hide-secret` to keep secrets out of the console.
- CPU and GPU startup checks, per-result CPU verification, an offline [Solana verifier](tools/verify_solana.py) for recovery phrases, keypairs and addresses, and end-to-end tests.

### Changed

- The Windows executable reserves 8 MiB of stack space to handle first-time OpenCL kernel compilation.

## 1.5.1 - 2026-12-21

### Added

- `--devices` lists all devices in separate OpenCL and CUDA groups, including devices reported by both backends.

## 1.5.0 - 2026-12-21

### Added

- OpenCL 1.2 GPU support for OpenPGP, Ethereum, TRON and Tor v3 onion generation, including both mnemonic modes. The driver compiles the selected kernel from source embedded in the Windows executable.
- `--opencl` selects OpenCL. Use `--opencl --force` to override working CUDA or proceed on an NVIDIA GPU without CUDA. `--force` alone is rejected.
- An [OpenCL-only build](README.md#opencl-only) for systems without the CUDA Toolkit, plus GPU selection tests and independent end-to-end checks.
- Windows file properties for `vanity-generator.exe`, including the program and file versions, description, original filename and Jinhong270 copyright.

### Changed

- CUDA remains the default on supported NVIDIA hardware. When the selected GPU cannot use CUDA, the generator announces the switch to OpenCL. When CUDA is missing on NVIDIA, it stops with installation instructions.
- Both backends use the same startup tests and CPU verification of matches. OpenCL clears entropy and parameter buffers after each mnemonic batch. See [SECURITY.md](SECURITY.md) for memory handling.
- The dashboard identifies the active backend and displays OpenCL compute units. OpenCL searches only use NVIDIA sensors when the PCI bus ID matches.

## 1.4.1 - 2026-12-20

### Added

- `ethereum` and `tor` are aliases for `eth` and `onion`. Both work with `help` and `--help`.
- Short hexadecimal Ethereum patterns now match prefixes. `ethereum 0xAbC`, `eth AbC`, `eth --pattern 0xAbC` and `eth --prefix 0xAbC` are equivalent. See [ETHEREUM.md](ETHEREUM.md).

### Changed

- TRON errors identify invalid Base58 characters and their positions, explain how to correct pattern lengths and overlaps, and distinguish invalid second characters from longer prefixes outside the address range. See [TRON.md](TRON.md#fixing-pattern-errors).
- A bare Ethereum `0x` or `0X` now produces an error even when other parts are present.

## 1.4.0 - 2026-12-19

### Added

- `onion` command: GPU search for Tor v3 onion service addresses with a chosen prefix, middle and/or suffix. Every match is saved as a ready to use Tor `HiddenServiceDir` (`hs_ed25519_secret_key`, `hs_ed25519_public_key` and `hostname`) in `--output <dir>` (default `onion-keys`), and no secret is printed. It has the pattern options of `eth` and `tron` (`--prefix`, `--middle`, `--middle-at`, `--suffix`, `--count`, `--device`, `--threads`) and its own CPU and GPU known-answer tests. See [ONION.md](ONION.md).
- The search walks along the Ed25519 curve in batches of 257 candidates that share one field inversion, needs only the `y` coordinate for prefix patterns, and computes the sign of `x` and the SHA3-256 checksum only for candidates that already match.
- Every GPU hit is recomputed on the CPU with the separate Ed25519 implementation of the `gpg` command and a separate SHA3-256 and base32 path before the key is saved. Every lane is retired after its first match, and the signing nonce prefix of every saved key is drawn fresh.
- `tools/verify_onion.py`: independent verifier for onion key folders (pure Python, never prints the secret key).
- `create_private_directory` in `src/common/secure.cpp`: creates directories readable by the current user only (mode `0700` on Linux, an inheritable access list for the current user on Windows).
- `.gitignore` covers `hs_ed25519_secret_key`, `hs_ed25519_public_key`, `onion-keys/` and `*.onion/`.

### Changed

- `src/gpg/ed25519.cpp` has a new function, `ed25519_scalar_point`, that returns the affine point of a base point multiplication. `onion` uses it for the start points of the lanes and for the verification of every hit. The OpenPGP code paths are unchanged.
- The display options of the help text now list `onion`.
- README: documents the `tron` and `onion` commands (`tron` was missing), lists the new files and shows the current version.

### Unchanged

- Key generation, the search kernels, the self-tests, the output format and every option of `gpg`, `eth`, `tron` and `monitor`.

## 1.3.0 - 2026-12-13

### Added

- `tron` command: GPU search for TRON (TRX) addresses with a chosen prefix, middle and/or suffix, from private keys or from BIP39 recovery phrases (derivation path `m/44'/195'/0'/0/0`). It has the options of `eth`, with `--ignore-case` instead of `--case-sensitive`, and its own CPU and GPU known-answer tests. See [TRON.md](TRON.md).
- `tools/verify_tron.py`: independent verifier for TRON results.

### Changed

- The incremental key search is now a template over the target type, so that `eth` and `tron` share it. The `eth` command behaves as before.

## 1.2.0 - 2026-12-08

### Security

- Memory residue: every buffer that can hold a secret (seeds, private keys, recovery phrases, passphrases, key packets, armored private keys, the text that is printed or saved) now lives in `SecureBytes` / `SecureString`, standard containers with an allocator that overwrites the memory before it is released and keeps it in its own pages. Growing a string or vector, building text from temporaries and returning early can no longer leave a readable copy in freed heap memory. This removes the copies that 1.1.0 left behind in the result printing, in the OpenPGP key serialisation and signing, in the passphrase salt buffer and in the passphrase prompt.
- The secure pages are locked in RAM (`VirtualLock` / `mlock`), so they are not written to the page file or swap while the program runs. If the system refuses, the search continues, everything is still wiped, and the program says so in the Search view and with a warning.
- A stack scrubber overwrites the dead stack below every routine that handled key material (scalar multiplication, BIP32 derivation, signing, address derivation, result printing, passphrase input).
- SHA-1, SHA-256 and SHA-512 no longer copy their input into a padded heap buffer. New streaming SHA-512 context (wipes itself) for Ed25519 signing, so the nonce prefix is never concatenated into a heap buffer.
- Results are written with `WriteFile` / `WriteConsoleW` / `write` and no longer pass through the buffered C runtime streams. Redirected output on Windows keeps its CRLF line endings.
- The BIP39 passphrase is read key by key without echo straight into secure memory (no iostream buffer, no growing string). `--passphrase` moves its value into secure memory at once and wipes every copy the program made of it, including `argv`. The passphrase salt blocks (`EthMnemonicParams`) are wiped on every exit path, also after the option check.
- GPU: device buffers are zeroed and synchronised before they are freed; in mnemonic mode the entropy buffer is cleared after every batch, and when the search ends the CUDA context is destroyed and the free video memory is overwritten with zeros (a reserve of at least 512 MB or 10 % is left alone).
- Process hardening: crash dialog and error-reporting hook off and no fast-fail report on `abort()` on Windows, core dumps off and non-dumpable on Linux, secure pages excluded from dumps. A failing random number generator now ends the process immediately without a crash report.
- Output and log files: on Windows a new file gets an access list that only contains the current user and is excluded from content indexing; on Linux `O_CLOEXEC` and `fsync` were added (mode `0600` as before).
- `tools/verify_eth.py` no longer prints the private key derived from a recovery phrase unless `--show-key` is given, and an invalid key or phrase no longer appears in the error message.
- `SECURITY.md` has a new "Memory handling" section that lists what is done and, just as important, what cannot be done.

### Added

- `--no-gpu-sweep` (mnemonic mode): skips the final overwrite of the free video memory.

### Changed

- The help key of the dashboard is now `h` (it was `?`). `H` works as well.

### Unchanged

- Key generation, the search kernels, the self-tests, the output format and every existing command line option.

## 1.1.0 - 2026-11-30

### Added

- Live dashboard for the `gpg` and `eth` commands. In an interactive terminal the single progress line is replaced by a panel that is redrawn in place and shows the search speed, board power, GPU voltage, energy efficiency (candidates per joule), temperature, clocks, throttling and search progress. Found keys are still printed above the panel, so they stay in the scrollback.
- Three views (overview, hardware, search) and a help view, switched with `1` `2` `3`, `Tab` and `?`; `p` pauses and resumes the search, `q` quits.
- `monitor` command: a live hardware view of an NVIDIA GPU without running any search.
- `--version` / `-V` and `vanity-generator version`.
- Display options for all commands: `--ui`, `--refresh`, `--no-color`, `--ascii`, `--unicode`, `--voltage`, `--duration` and `--log`.
- CSV telemetry log (`--log`): one row per second with speed, power, voltage, temperature, clocks, efficiency and energy. It never contains key material.
- Run summary at the end of every run: runtime, speed, power, energy, efficiency, voltage, temperature, clocks and any throttling that was seen.
- Telemetry comes from the NVIDIA management library (NVML), loaded at run time from the system directory; the GPU used by CUDA is matched to the NVML device by its PCI bus ID.
- GPU voltage is read through `nvidia-smi -q -d VOLTAGE`, because NVML has no voltage call. It shows `n/a` when the driver does not report it, and `--voltage off` disables the helper process.

### Changed

- The progress line of non-interactive output (pipes, `--ui plain`) now also shows power, voltage and efficiency when they are available, and is printed every 10 seconds when stderr is redirected.
- The exit code is 0 when a run ends because `--duration` elapsed.
- The static start-up banner is only printed in plain mode; the dashboard shows the same information.

### Unchanged

- Key generation, the search kernels, the self-tests, the output format and every existing option.

## 1.0.0

- First release: GPU accelerated vanity generator for OpenPGP (Ed25519) keys and Ethereum addresses (private key and BIP39 recovery phrase modes) with CPU verification of every result and start-up self-tests.

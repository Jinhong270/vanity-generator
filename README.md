# vanity-generator

GPU-accelerated vanity generator for **OpenPGP (GnuPG) keys** and **Ethereum addresses**. Command line only. Written for NVIDIA GPUs, including the RTX 50 series (CUDA, `sm_120`).

The program has two sub-commands. Each one has its own help, so the options of one never get mixed up with the other:

| Command | What it generates |
| --- | --- |
| `vanity-generator gpg` | An Ed25519 OpenPGP key (GnuPG compatible) whose fingerprint starts and/or ends with the digits you choose |
| `vanity-generator eth` | An Ethereum address with the digits you choose at the start, in the middle and/or at the end, from a private key or from a BIP39 recovery phrase |

```
vanity-generator help            overview of the commands
vanity-generator gpg --help      options of the GPG generator
vanity-generator eth --help      options of the Ethereum generator
```

Quick start:

```
vanity-generator eth --prefix 8888 --suffix 6666 --output vanity.secret --hide-secret
vanity-generator eth --mode mnemonic --words 24 --ask-passphrase "*CAFE" --output vanity.secret --hide-secret
vanity-generator gpg --prefix 8888 --suffix 6666 --uid "Alice <alice@example.org>" --output alice.asc --hide-secret
```

## Project layout

```
src/main.cpp          command dispatcher (gpg, eth, help)
src/common/           shared code: secure random numbers, hashing, pattern parser, console input, formatting
src/gpg/              OpenPGP generator: Ed25519, key packets, CUDA kernel, command line
src/eth/              Ethereum generator: secp256k1, Keccak-256, BIP39/BIP32, CUDA kernels, command line, self-tests
tools/verify_eth.py   independent verifier for Ethereum results
```

## Requirements

- Windows 10 or 11, x64
- Visual Studio 2026 with the "Desktop development with C++" workload
- NVIDIA CUDA Toolkit 13.x with the Visual Studio Integration component (RTX 50 series needs CUDA 12.8 or newer)
- A current NVIDIA driver

## Build

1. Install Visual Studio first, then the CUDA Toolkit, so the Visual Studio Integration is registered.
2. Open `vanity-generator.slnx`, select `Release | x64` and build.

The project reads the toolkit version from the `CUDA_PATH` environment variable. If MSBuild cannot find `CUDA <version>.props`, pass the version explicitly:

```
msbuild vanity-generator.vcxproj /p:Configuration=Release /p:Platform=x64 /p:CudaVersion=13.4
```

GPU code is generated for `sm_86`, `sm_89` and `sm_120` (RTX 30, RTX 40, RTX 50). Edit `CodeGeneration` in the project file to add other architectures.

Every start of the `eth` generator first runs built-in known-answer tests on the CPU and on the GPU, and the `gpg` generator runs a GPU self-test. Either generator refuses to continue if a test fails (see [SECURITY.md](SECURITY.md)).

## Ethereum addresses: `vanity-generator eth`

An Ethereum address is the last 20 bytes of the Keccak-256 hash of the public key, written as 40 hexadecimal digits after `0x`. The leading `0x` is part of every address and cannot be changed; everything after it can be chosen.

### Modes

| Mode | Every candidate is | Use it when |
| --- | --- | --- |
| `--mode key` (default) | an independent random private key | you only need the private key; this is by far the fastest mode |
| `--mode mnemonic` | a random BIP39 recovery phrase of 12 or 24 words, optionally with a passphrase | you want a normal wallet backup; the address is the first account at `m/44'/60'/0'/0/0` |

Mnemonic mode is much slower than key mode because every candidate needs a full BIP39 seed derivation (PBKDF2-HMAC-SHA512 with 2048 iterations) and three secp256k1 multiplications for the BIP32 path, while key mode only needs one point addition and one Keccak-256 per candidate.

Mnemonic options:

- `--words 12` or `--words 24` selects the phrase length (128 or 256 bits of entropy).
- `--ask-passphrase` asks for an optional BIP39 passphrase ("25th word") without echo. `--passphrase <text>` does the same from the command line, but the text may end up in your shell history. Only printable ASCII is accepted, because other characters would need Unicode NFKD normalization, which is not implemented, and could give a different wallet in other software.
- The passphrase is never written to the output file. Without it the recovery phrase leads to a different, empty wallet, so keep it safe. Make sure that the wallet you use supports a BIP39 passphrase before you rely on it: hardware wallets usually do, while some software wallets (MetaMask, at the time of writing) have no passphrase field.

### Patterns

A pattern consists of hexadecimal digits and `*`. A single run of `*` is stretched to fill the 40 digits; a pattern with several `*` groups must be exactly 40 characters long and each `*` then stands for one digit. A leading `0x` is accepted and ignored. Put patterns that contain `*` in quotes.

| You want | Command |
| --- | --- |
| starts with `0x8888` | `eth "8888*"` or `eth --prefix 8888` |
| ends with `6666` | `eth "*6666"` or `eth --suffix 6666` |
| both | `eth "8888*6666"` or `eth --prefix 8888 --suffix 6666` |
| digits in the middle, centered | `eth --middle DEAD` (`0x******************DEAD******************`) |
| digits in the middle, at a position | `eth --middle DEAD --middle-at 10` |
| start, middle and end | `eth --prefix 888 --middle DEAD --middle-at 18 --suffix 666` |
| a full 40 character template | `eth "8888**************DEAD**************6666"` |

`--middle-at` counts the 40 digits after `0x` starting at 0, so `--middle-at 18` puts the first middle digit at the 19th position.

### Letter case (EIP-55)

Wallets and block explorers show an address with mixed upper and lower case letters, for example `0xaBC3958eB3228aa27a9F9372a818102D723AdD00`. The casing is only a checksum (EIP-55) and has no meaning for the network.

- By default the case of the letters in your pattern is ignored: `abc*`, `ABC*` and `AbC*` all find the same addresses, and the casing of the address that the program prints is whatever its checksum says.
- With `--case-sensitive` the case of every letter `a` to `f` in your pattern must also match the checksum casing. `eth --case-sensitive "abc*"` only finds addresses that wallets show as `0xabc...`, and `eth --case-sensitive --prefix AbC` only finds addresses that start with `0xAbC`. Digits and `*` are not affected.
- Every letter in a case-sensitive pattern halves the chance of a match, so each one doubles the expected work. The start-up banner shows the number of letters and the resulting expected work.

### Options

| Option | Description |
| --- | --- |
| `--pattern <text>` | address pattern, may also be given as the first argument |
| `--prefix <hex>`, `--middle <hex>`, `--suffix <hex>` | alternative to `--pattern` |
| `--middle-at <n>` | position of the first middle digit, 0 to 39, default centered |
| `--case-sensitive` | also match the case of the pattern letters against the EIP-55 checksum casing, default off |
| `--mode <key\|mnemonic>` | candidate type, default `key` |
| `--words <12\|24>` | phrase length, default 12 (mnemonic mode) |
| `--passphrase <text>` | BIP39 passphrase (mnemonic mode) |
| `--ask-passphrase` | ask for the BIP39 passphrase without echo (mnemonic mode) |
| `--count <n>` | number of matches to find, default 1 |
| `--device <n>` | CUDA device index, default 0 |
| `--threads <n>` | CPU threads for generating start keys (key mode), default all |
| `--output <file>` | append the results, including the secrets, to this file |
| `--hide-secret` | do not print secrets to the console, needs `--output` |

Press `Ctrl+C` to stop.

Examples:

```
vanity-generator eth --prefix 8888 --suffix 6666 --output vanity.secret --hide-secret
vanity-generator eth --prefix 888 --middle DEAD --middle-at 18 --suffix 666 --count 3
vanity-generator eth --case-sensitive --prefix AbC --suffix dEf --output vanity.secret --hide-secret
vanity-generator eth --mode mnemonic --words 12 "*CAFE" --output vanity.secret
vanity-generator eth --mode mnemonic --words 24 --ask-passphrase --prefix 8888 --output vanity.secret --hide-secret
```

### Output

```
=== match 1 ===
address     : 0x<40 digits, EIP-55 checksum casing>
mode        : mnemonic, 12 words, no passphrase
path        : m/44'/60'/0'/0/0
saved to    : vanity.secret
mnemonic    : <12 or 24 words>
private key : 0x<64 hex digits>
```

In key mode there is no `path` and no `mnemonic` line. With `--output` the same information is appended to the file; with `--hide-secret` the `mnemonic` and `private key` lines stay out of the console.

Name output files `*.secret` (or `*.asc`, `*.gpg`): these names are in `.gitignore`. Never commit generated keys to Git, and delete the file after you have stored the key in your wallet.

### Using the result

- Key mode: import the private key into your wallet ("Import account" in MetaMask and most wallets).
- Mnemonic mode: import the recovery phrase into a wallet that derives its first account at `m/44'/60'/0'/0/0` (MetaMask and Trust Wallet do, for example). A wallet that uses another derivation path shows different addresses; the vanity address is always the one at `m/44'/60'/0'/0/0`.

Before you put funds on a vanity address, check it with an independent implementation on an offline machine. `tools/verify_eth.py` is a self-contained Python script (no third-party packages, no network) that recomputes the address from a private key or a recovery phrase:

```
python tools/verify_eth.py key --expect 0x<address>
python tools/verify_eth.py mnemonic --expect 0x<address>
```

Then send a small test amount first and make sure you can move it out again.

### Difficulty

Every additional fixed digit multiplies the expected work by 16, so the expected number of candidates per match is `16^n` for `n` fixed digits (`n` counts the digits of prefix, middle and suffix together). With `--case-sensitive` every letter among them doubles it again: `16^n * 2^L` for `L` letters.

| Fixed digits | Candidates per match |
| --- | --- |
| 4 | 6.6e4 |
| 6 | 1.7e7 |
| 8 | 4.3e9 |
| 10 | 1.1e12 |
| 12 | 2.8e14 |

The expected time is that number divided by the speed of your GPU, which the program measures and prints while it runs (`H/s`, `kH/s`, `MH/s` or `GH/s`, together with the expected time per match). Expect key mode to be several orders of magnitude faster than mnemonic mode.

## OpenPGP keys: `vanity-generator gpg`

### How it works

An OpenPGP v4 fingerprint is the SHA-1 of the public key packet, and that packet contains the key creation time. For an Ed25519 key the hashed data is exactly 54 bytes, which is a single SHA-1 block, and only the 4-byte creation time changes between candidates.

1. The CPU generates fresh random Ed25519 keys.
2. For every public key the GPU hashes every creation time between `--from` and `--to` and compares the fingerprint with your pattern.
3. Every hit is verified again on the CPU and written out as an armored private key that GnuPG can import.

The creation time is embedded in the exported key and is part of the fingerprint. If it is changed later, the fingerprint changes too.

### Usage

```
vanity-generator gpg --pattern <pattern> [options]
```

| Pattern | Meaning |
| --- | --- |
| `DEADBEEF*` | fingerprint starts with `DEADBEEF` |
| `*CAFE1234` | fingerprint ends with `CAFE1234` (the key ID ends with it too) |
| `8888*6666` | fixed start and fixed end |

A single run of `*` is stretched to fill the 40 digits. A pattern with several `*` groups must be exactly 40 characters long, and each `*` then stands for one digit.

| Option | Description |
| --- | --- |
| `--pattern <text>` | fingerprint pattern, may also be given as the first argument |
| `--prefix <hex>`, `--suffix <hex>` | alternative to `--pattern` |
| `--uid <text>` | user ID, default `Vanity Key <vanity@localhost>` |
| `--from <time>` | earliest creation time, default `2015-01-01` |
| `--to <time>` | latest creation time, default now |
| `--count <n>` | number of matches to find, default 1 |
| `--device <n>` | CUDA device index, default 0 |
| `--threads <n>` | CPU threads for key generation, default all |
| `--output <file>` | append armored private keys to this file |
| `--hide-secret` | do not print private keys to the console, needs `--output` |

Times are Unix seconds, `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS`, all in UTC. Press `Ctrl+C` to stop.

Examples:

```
vanity-generator gpg --prefix 8888 --suffix 6666 --uid "Alice <alice@example.org>" --output alice.asc
vanity-generator gpg "*CAFEBABE" --from 2020-01-01 --to 2024-12-31 --count 3
```

### Output

```
=== match 1 ===
fingerprint : <40 hex digits>
key id      : <last 16 hex digits>
created     : 2020-01-01 05:00:28 UTC (unix 1577854828)
private key : <64 hex digits, the Ed25519 seed>

-----BEGIN PGP PRIVATE KEY BLOCK-----
...
```

Never commit generated keys to Git. Import the key into GnuPG and then delete the file:

```
gpg --import alice.asc
gpg --list-secret-keys --keyid-format long
```

GnuPG asks for a passphrase to protect the imported key. The key has certify and sign capabilities. To add an encryption subkey later, use `gpg --edit-key <fingerprint>` and `addkey`; the primary key and its fingerprint stay the same.

### Difficulty

Every additional fixed digit multiplies the expected work by 16, so the expected number of fingerprints per match is `16^n` for `n` fixed digits. The program prints the measured rate and the expected time per match while it runs. The search is not limited by the creation time window, because new random keys are generated continuously. Keep the window at least a few weeks wide: with a very short window the CPU cannot generate keys fast enough to keep the GPU busy.

## Security

See [SECURITY.md](SECURITY.md) for the full model. In short:

- Every secret comes straight from the operating system CSPRNG (`BCryptGenRandom` on Windows, `getrandom` on Linux). There is no pseudo random generator, no small seed and no user supplied seed, which avoids the weak-seed flaw that made the Profanity vanity address generator exploitable.
- Ethereum key mode starts every GPU search lane from its own fresh 256-bit random key, retires a lane as soon as it finds a match, and only ever shows the GPU public points. Mnemonic mode draws fresh entropy for every single candidate.
- The program makes no network requests and links no networking library.
- Secret material is wiped from memory after use and secret-dependent table lookups are constant time.
- Every GPU hit is verified on the CPU, and the `eth` generator runs known-answer self-tests (including public test vectors such as the `abandon ... about` recovery phrase) on the CPU and the GPU at start-up.
- This project has not been independently audited. Generate important keys on a trusted, offline machine and verify them with `tools/verify_eth.py` or another independent tool.

## Troubleshooting

- `CUDA <version>.props was not found`: install the Visual Studio Integration component of the CUDA Toolkit, or pass `/p:CudaVersion=<installed version>`.
- `nvcc fatal : Host compiler targets unsupported OS` or other host compiler errors: install the "MSVC v143 build tools" component and set `PlatformToolset` to `v143`.
- `no kernel image is available for execution on the device`: add your GPU architecture to `CodeGeneration`.
- `GPU self-test failed`: the GPU produced a wrong result for a known test. Do not use the program on this machine until the cause is found (overclocking, an unstable GPU or a broken driver are the usual suspects).

## License

Apache License 2.0, see [LICENSE.txt](LICENSE.txt).

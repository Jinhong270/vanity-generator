# TRON addresses: `vanity-generator tron`

`vanity-generator tron` searches for a TRON (TRX) address that starts, contains and/or ends with the characters you choose. It has the same two modes, the same safety measures and almost the same options as `eth`.

A TRON address is derived like an Ethereum address (Keccak-256 of the public key, last 20 bytes), then prefixed with the byte `0x41` and written in Base58Check. The result is always 34 characters and always starts with `T`.

```
vanity-generator tron --suffix 8888 --output vanity.secret --hide-secret
vanity-generator tron --prefix TRX --suffix 66 --output vanity.secret --hide-secret
vanity-generator tron --ignore-case --suffix babe
vanity-generator tron --mode mnemonic --words 24 --ask-passphrase "TAbc*" --output vanity.secret --hide-secret
```

## Modes

| Mode | Every candidate is | Use it when |
| --- | --- | --- |
| `--mode key` (default) | an independent random private key | you only need the private key; this is by far the fastest mode |
| `--mode mnemonic` | a random BIP39 recovery phrase of 12 or 24 words, optionally with a passphrase | you want a normal wallet backup; the address is the first account at `m/44'/195'/0'/0/0` |

`m/44'/195'/0'/0/0` is the standard TRON derivation path (195 is the SLIP-44 coin type of TRX), the first account of TronLink and of the other wallets that follow it. A wallet that uses another path shows other addresses; the vanity address is always the one at this path. Passphrase handling is the same as for `eth`: only printable ASCII, never written to the output file, and not every wallet supports a BIP39 passphrase, so test the complete restore procedure with a small amount first.

## Patterns

A pattern is matched against the complete 34 character address, so it starts with `T`. It consists of Base58 characters and `*`. A single run of `*` is stretched to fill the 34 characters; a pattern with several `*` groups must be exactly 34 characters long, and each `*` then stands for one character. Put patterns that contain `*` in quotes.

| You want | Command |
| --- | --- |
| starts with `TAbc` | `tron "TAbc*"` or `tron --prefix TAbc` |
| ends with `8888` | `tron "*8888"` or `tron --suffix 8888` |
| both | `tron "TX*6666"` or `tron --prefix TX --suffix 6666` |
| characters in the middle, centered | `tron --middle Abc` |
| characters in the middle, at a position | `tron --middle Abc --middle-at 12` |
| start, middle and end | `tron --prefix TX --middle Abc --middle-at 12 --suffix 66` |
| a full 34 character template | `tron "TX**********Abc*****************66"` |

`--middle-at` counts the 34 characters starting at 0, so position 0 is the leading `T`.

Things that follow from the address format:

- Base58 has no `0`, `O`, `I` and `l`. They never appear in an address and are rejected in a pattern (with `--ignore-case`, `O`, `I` and `l` are read as `o`, `i` and `L`).
- The character after the leading `T` is always one of `9ABCDEFGHJKLMNPQRSTUVWXYZ`. A pattern that no address can match, such as `T8*` or `Tabc*`, is rejected at start-up instead of searching forever.
- That second character is not evenly distributed: `T9` is about 30 times rarer and `TZ` about 3 times rarer than a typical second character, and the difficulty shown by the program takes this into account.

### Fixing pattern errors

| Input | What to change |
| --- | --- |
| `--prefix Abc` | Include the fixed first character. Use `--prefix TAbc`. |
| `--prefix T` or `"T*"` | Choose at least one character after the fixed `T`. Try `--prefix TA` or `--suffix 88`. |
| `--prefix T8` | The second character must be one of `9ABCDEFGHJKLMNPQRSTUVWXYZ`. Use `--suffix 8` if you want a final `8`. |
| `"Tabc*"` | The second character must be uppercase here. Try `"TAbc*"` or `--ignore-case "Tabc*"`. |
| `"T91*"` or `"TZz*"` | `T9` and `TZ` lie at the edges of the address range. The next character can put the prefix outside that range. Shorten the prefix or choose one within the bounds shown in the error. |
| `--suffix 80` | Character 2 of the suffix is `0`, which Base58 excludes even with `--ignore-case`. Choose another digit such as `8`. |
| `--prefix "TX*"` | Use `--prefix TX` for literal characters or `"TX*"` as a pattern. |
| `--prefix TX --middle Ab --middle-at 1` | The middle overlaps the prefix. Choose a position within the reported range or omit `--middle-at` to center the middle. |

Character numbers in input errors start at 1 within the named argument. The `--middle-at` option uses a zero-based position in the complete address.

### Letter case

Unlike the checksum casing of Ethereum addresses, the case of a Base58 character is part of the address: `TAbc` and `Tabc` are different addresses. By default the case of every letter in your pattern must match exactly. With `--ignore-case` upper and lower case are both accepted, which halves the expected work for every letter that exists in both cases (`b` and `B`, but not `i`, `o` and `L`, whose other case is not in the alphabet).

## Options

| Option | Description |
| --- | --- |
| `--pattern <text>` | address pattern, may also be given as the first argument |
| `--prefix <text>`, `--middle <text>`, `--suffix <text>` | alternative to `--pattern`; the prefix starts with `T` |
| `--middle-at <n>` | position of the first middle character, 0 to 33, default centered |
| `--ignore-case` | accept upper and lower case for every letter of the pattern, default off |
| `--mode <key\|mnemonic>` | candidate type, default `key` |
| `--words <12\|24>` | phrase length, default 12 (mnemonic mode) |
| `--passphrase <text>` | BIP39 passphrase (mnemonic mode), visible in shell history and process listings |
| `--ask-passphrase` | ask for the BIP39 passphrase without echo (mnemonic mode) |
| `--count <n>` | number of matches to find, default 1 |
| `--device <n>` | GPU index, default 0. See [GPU selection](README.md#gpu-selection) |
| `--opencl` | Select OpenCL explicitly |
| `--force` | Allow `--opencl` when CUDA is available or missing on NVIDIA |
| `--threads <n>` | CPU threads for generating start keys (key mode), default all |
| `--output <file>` | append the results, including the secrets, to this file (created readable by your user only) |
| `--hide-secret` | do not print secrets to the console, needs `--output` |
| `--no-gpu-sweep` | Skip the final CUDA memory sweep in mnemonic mode. See [SECURITY.md](SECURITY.md) |

The display options of the dashboard (`--ui`, `--refresh`, `--no-color`, `--ascii`, `--unicode`, `--voltage`, `--duration`, `--log`) work as for the other commands. Press `Ctrl+C` or `q` to stop.

## Output

```
=== match 1 ===
address     : T<33 Base58 characters>
mode        : mnemonic, 12 words, no passphrase
path        : m/44'/195'/0'/0/0
saved to    : vanity.secret
mnemonic    : <12 or 24 words>
private key : <64 hex digits>
```

In key mode there is no `path` and no `mnemonic` line. The private key is printed without `0x`, the way TRON wallets expect it. With `--output` the same information is appended to the file; with `--hide-secret` the `mnemonic` and `private key` lines stay out of the console. Name output files `*.secret` (they are in `.gitignore`), never commit them, and delete the file after you have stored the key in your wallet.

## Using the result

- Key mode: import the private key (64 hexadecimal digits) into your wallet, for example "Import wallet / Private key" in TronLink.
- Mnemonic mode: import the recovery phrase into a wallet that derives its first account at `m/44'/195'/0'/0/0`.

Run [`verify tron`](README.md#offline-verification) to check a text export or enter the secret at a hidden prompt. Add `--ask-passphrase` for a protected text export. The full address comparison is case-sensitive.

```
vanity-generator verify tron vanity.secret
vanity-generator verify tron key --expect YOUR_TRON_ADDRESS
vanity-generator verify tron mnemonic --expect YOUR_TRON_ADDRESS
```

For an independent offline check, `tools/verify_tron.py` recomputes the address from a private key or a recovery phrase. Keep `tools/verify_eth.py` in the same directory.

```
python tools/verify_tron.py key --expect T<address>
python tools/verify_tron.py mnemonic --expect T<address>
```

Then send a small test amount first and make sure you can move it out again.

A vanity pattern is not a proof of identity. Anyone can generate another address with the same first and last characters, so always compare the whole address before you send funds to it.

## Difficulty

Every additional fixed character multiplies the expected work by 58. Expected number of candidates per match:

| Fixed characters after the `T` | As a prefix (typical second character) | As a suffix |
| --- | --- | --- |
| 1 | 23 | 58 |
| 2 | 1.4e3 | 3.4e3 |
| 3 | 7.9e4 | 2.0e5 |
| 4 | 4.6e6 | 1.1e7 |
| 5 | 2.6e8 | 6.6e8 |
| 6 | 1.5e10 | 3.8e10 |
| 7 | 8.9e11 | 2.2e12 |
| 8 | 5.2e13 | 1.3e14 |

A prefix and a suffix multiply: `TRX*888` is about 2.6e8. With `--ignore-case` every letter that exists in both cases halves the work: `*babe` is 1.1e7, and 7.1e5 with `--ignore-case`. The program computes the exact figure for your pattern and shows it at start-up and in the dashboard together with the expected time per match; mnemonic mode is much slower than key mode for the reason given in the `eth` section of the README.

## How the matching works

The first characters of an address are decided by the leading bytes of the 20 byte hash, so a prefix is checked by comparing the hash with a few numeric ranges and needs no further work. Characters elsewhere also depend on the 4 byte Base58Check checksum (two SHA-256 hashes of the address). For candidates that pass the prefix check, the GPU computes the checksum and converts the address to Base58 from the end, stopping at the first character that does not match. A pattern with only a prefix therefore costs about as much per candidate as an Ethereum address; a pattern with a suffix or middle part also needs the two SHA-256 hashes for every candidate.

## Security

The `tron` command shares the search engine, the memory handling and the security model of `eth`; see [SECURITY.md](SECURITY.md), in particular "Randomness and the Profanity flaw", "Key mode", "Mnemonic mode" and "Memory handling". Specific to `tron`:

- Every GPU hit is recomputed on the CPU before anything is printed: the private key is rebuilt, the address is derived again with a full fixed-base multiplication, and the Base58Check text is produced by a separate implementation (the SHA-256 of `hash.cpp`, a byte-wise Base58 encoder) and compared with your pattern character by character. A result that fails this check is discarded with a warning.
- At every start the program runs the `eth` CPU self-test (it covers the shared SHA-2, Keccak-256, secp256k1 and BIP39/BIP32 code) and the TRON self-tests: Base58Check addresses of known keys and of the USDT contract, pattern matching on the GPU code path and on the text path (exact, prefix, suffix, middle, wrong case, `--ignore-case`), recovery phrase vectors at `m/44'/195'/0'/0/0` with and without a passphrase, and the incremental key search. The GPU kernels of the selected mode then run the same vectors. If any check fails the program stops.
- The pattern and the numeric ranges derived from it are public values and are the only TRON-specific data that the GPU receives. Private keys never reach the GPU in key mode.

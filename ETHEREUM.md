# Ethereum addresses with `vanity-generator eth`

`eth` and `ethereum` run the same command. To generate an address starting with `0xAbC` in exactly that case, run

```
vanity-generator ethereum 0xAbC --case-sensitive --output vanity.secret --hide-secret
```

The program appends the result, including the private key, to `vanity.secret`. Use a private, writable location. If the file write fails, the search stops with an error and the secret stays off the console.

Run `vanity-generator help ethereum` or `vanity-generator eth --help` for the full option list.

## Patterns

An Ethereum address starts with `0x` followed by 40 hexadecimal digits (`0` to `9`, `a` to `f` or `A` to `F`). You can include `0x` or `0X` at the start of a pattern or a `--prefix` value. The marker takes up none of the 40 positions. A short value such as `0xAbC` is shorthand for `"0xAbC*"`.

All of these forms select the same three leading digits, ignoring case by default.

| Form | Arguments after `vanity-generator` |
| --- | --- |
| Short prefix | `ethereum 0xAbC` or `eth AbC` |
| Explicit pattern | `eth --pattern 0xAbC` |
| Wildcard pattern | `eth "0xAbC*"` or `eth "AbC*"` |
| Prefix option | `eth --prefix 0xAbC` or `eth --prefix AbC` |

Use either one pattern or a combination of `--prefix`, `--middle` and `--suffix`. The three parts take literal hex digits. Omit `0x` from `--middle` and `--suffix`. A bare `0x` is invalid because it specifies no digits to match.

| Match | Arguments after `vanity-generator` |
| --- | --- |
| Ends in `88` | `eth "*88"` or `eth --suffix 88` |
| Starts with `0xab` and ends in `88` | `eth "0xab*88"` or `eth --prefix 0xab --suffix 88` |
| Has `cd` in the center | `eth --middle cd` |
| Has `cd` at positions 10 and 11 | `eth --middle cd --middle-at 10` |
| Combines all three parts | `eth --prefix 0xa --middle cd --middle-at 10 --suffix 8` |

`--middle-at` counts from 0 to 39, with 0 immediately after `0x`. The middle must fit between the prefix and suffix without overlap. By default the program centers the middle and shifts it if needed to fit.

Quote patterns containing `*` so the shell passes them through unchanged. One group of consecutive stars fills the remaining positions. With two or more groups, the template must contain exactly 40 characters after the optional `0x`, and each star matches one digit. For example, `"0xa*********cd***************************8"` matches the last row of the table.

### Letter case

The program prints addresses with EIP-55 checksum casing. By default `0xabc`, `0xABC` and `0xAbC` all request the same prefix. Add `--case-sensitive` to match the displayed case of every specified letter in the prefix, middle and suffix. The case of the optional `0x` marker has no effect.

## Modes and options

`--mode key` is the default and the faster mode. It produces a private key for each matching address. Use `--mode mnemonic` for a BIP39 recovery phrase. The program derives the first account at `m/44'/60'/0'/0/0`.

```
vanity-generator eth --mode mnemonic --words 24 --ask-passphrase --prefix 0xab --output recovery.secret --hide-secret
```

| Option | Description |
| --- | --- |
| `--words <n>` | Choose 12 words (default) or 24 words in mnemonic mode. |
| `--ask-passphrase` | Enter and confirm a BIP39 passphrase without echo in mnemonic mode. |
| `--passphrase <text>` | Supply the passphrase on the command line in mnemonic mode. Shell history and process listings may expose it. |
| `--count <n>` | Stop after this many matches. The default is 1. |
| `--device <n>` | GPU index, default 0. See [GPU selection](README.md#gpu-selection) |
| `--opencl` | Select OpenCL explicitly |
| `--force` | Allow `--opencl` when CUDA is available or missing on NVIDIA |
| `--threads <n>` | Select the CPU thread count for generating starting keys in key mode. The default uses all available threads. |
| `--output <file>` | Append results and secrets to a file in plain text. |
| `--hide-secret` | Keep secrets off the console. Requires `--output`. |
| `--no-gpu-sweep` | Skip the final CUDA memory sweep in mnemonic mode. See [SECURITY.md](SECURITY.md) |

The [dashboard options](README.md#display-options) include `--duration` for a time limit and `--log` for a telemetry CSV. Press `q` or `Ctrl+C` to stop.

## Output and verification

Each saved result contains the address, mode and private key (`0x` followed by 64 hexadecimal digits). Mnemonic mode also saves the derivation path and recovery phrase. The optional BIP39 passphrase accepts up to 255 printable ASCII characters. Store it separately. The file records whether a passphrase was used but omits its value. The private key in the file works on its own, even when you used a passphrase.

Keep the output private. The repository ignores `*.secret` files, but anyone who can read one can see its contents. Without `--hide-secret`, the program also prints secrets to the console.

Run [`verify eth`](README.md#offline-verification) to check an export or type a private key or recovery phrase at a hidden prompt. Use `--ask-passphrase` when a saved phrase requires a passphrase. Replace `0xYOUR_ADDRESS` with the complete address, including `0x`.

```
vanity-generator verify eth vanity.secret
vanity-generator verify eth key --expect 0xYOUR_ADDRESS
vanity-generator verify eth mnemonic --expect 0xYOUR_ADDRESS
```

For an independent offline check, use [tools/verify_eth.py](tools/verify_eth.py) with Python 3.8 or newer. It uses the standard library and prompts for the secret.

```
python tools/verify_eth.py key --expect 0xYOUR_ADDRESS
python tools/verify_eth.py mnemonic --expect 0xYOUR_ADDRESS
```

For a recovery phrase, enter the original passphrase when prompted or leave it blank if you used none. The script reports `MATCH` or `MISMATCH` for the full address, ignoring letter case. To check a case-sensitive pattern, also compare the casing of the address the script prints.

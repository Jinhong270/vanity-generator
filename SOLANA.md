# Solana addresses

`vanity-generator sol` and `vanity-generator solana` generate Ed25519 keypairs locally. Use a GPU with CUDA or OpenCL. A search needs no RPC endpoint, wallet connection or existing private key.

## Generate and verify one keypair

```powershell
.\vanity-generator.exe sol "A*88" --keypair wallet.keypair.json --hide-secret
python tools/verify_solana.py wallet.keypair.json
```

The first command searches for an address starting with `A` and ending in `88`. Omit `"A*88"` for a random address. The second command derives the public key again from the saved seed. Compare the entire printed address with the generator's result. To check it automatically, add `--expect <address>` to the verifier. Keep the bundled Python 3 scripts in the same directory. The verifier imports the BIP39 word list and Ed25519 routines from `verify_eth.py` and `verify_onion.py`.

**Keep the keypair file private.** Both export formats contain an unencrypted signing key. Use `--hide-secret` to keep it out of terminal output. A file write failure stops the search.

## Recovery phrases

The default `--mode key` uses an independent random Ed25519 seed. Choose `--mode mnemonic` for a new English [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) recovery phrase for every candidate. The default is 12 words. Use `--words 24` for 24 words. All address patterns work in both modes. Mnemonic searches take longer because each candidate needs the full derivation.

```powershell
.\vanity-generator.exe sol --mode mnemonic --suffix 7 --output sol.secret --hide-secret
python tools/verify_solana.py sol.secret
```

To use an optional BIP39 passphrase and export the same key as a Solana CLI JSON file, run the following commands.

```powershell
.\vanity-generator.exe solana --mode mnemonic --words 24 --ask-passphrase --output recovery.secret --keypair recovery.keypair.json --hide-secret
python tools/verify_solana.py recovery.secret --ask-passphrase
python tools/verify_solana.py recovery.keypair.json
```

- Restore the phrase with the same passphrase and [Solana derivation path](https://solana.com/developers/cookbook/wallets/restore-from-mnemonic) `m/44'/501'/0'/0'`. The generator uses [SLIP-0010 Ed25519](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) with four hardened steps. Wallets can use different paths. Compare the complete restored address.
- `--ask-passphrase` prompts twice without echo. A passphrase can contain up to 255 printable ASCII characters. `--passphrase <text>` can expose it in shell history. The passphrase is never saved. A different passphrase derives a different key.
- **A passphrase does not encrypt either file.** Anyone who has the exported private key can use it without the phrase or passphrase. Protect both files.
- The verifier checks the word count, word list, checksum, derived seed, public key and address. Save batches with different passphrases in separate files. Each verification run takes one passphrase for all marked records.
- `--count` works with text output. To export both formats for one match, give `--output` and `--keypair` different paths. With `--hide-secret`, mnemonic mode requires `--output` because JSON cannot preserve the phrase.

## Patterns

A [Solana account address](https://solana.com/docs/core/accounts) generated here is the 32-byte Ed25519 public key encoded in Base58. The address has 32 to 44 characters, usually 43 or 44. Each leading zero byte becomes a `1`.

| Example | Matches |
| --- | --- |
| `sol Ab` or `sol --prefix Ab` | Starts with `Ab` |
| `sol "*77"` or `sol --suffix 77` | Ends with `77` |
| `sol --pattern "A*9"` | Starts with `A` and ends with `9` |
| `sol --middle B7` | Contains `B7` at the center, rounded left when needed |
| `sol --prefix A --middle B --middle-at 7 --suffix 9` | Starts with `A`, has `B` at the eighth character and ends with `9` |
| `sol --ignore-case --suffix ab` | Ends with `ab`, `Ab`, `aB` or `AB` |

- Base58 uses `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`. Matching is case-sensitive by default. With `--ignore-case`, a letter can match any case that exists in the alphabet. The printed address always preserves the actual case.
- One group of consecutive `*` characters expands to fill the remaining space, including zero characters. With multiple groups, each `*` matches one character and the whole pattern must have the same length as the address.
- Use either a pattern or literal parts. The parts cannot overlap. The default middle position stays as close to the center as the prefix and suffix allow. `--middle-at` uses a zero-based index and skips addresses too short to fit.
- The estimate counts matching Base58 strings across the possible lengths for 32 bytes. For example, a leading `1` requires a zero first byte and takes about 256 attempts on average. The estimate assumes uniformly distributed bytes and does not guarantee a match or a completion time.

## Export formats

| Option | Behavior |
| --- | --- |
| `--keypair <file>` | Creates one new [Solana CLI keypair JSON file](https://docs.rs/solana-keypair/latest/src/solana_keypair/lib.rs.html) containing a 64-byte array. Existing files are refused. Requires `--count 1`, the default. |
| `--output <file>` | Appends an address and Base58 private key per match, plus the recovery phrase and path in mnemonic mode. Use a dedicated file for Solana results. |
| `--hide-secret` | Suppresses console secrets. Requires `--output` in mnemonic mode or either file option in key mode. |

Key mode accepts one file option. Without `--hide-secret`, the console shows the Base58 private key and any recovery phrase. Both key formats encode the 32-byte Ed25519 seed followed by its 32-byte public key.

```powershell
.\vanity-generator.exe solana --suffix 88 --count 3 --output sol.secret --hide-secret
python tools/verify_solana.py sol.secret
```

## GPU and runtime options

Use `--threads <n>` to verify multiple hits in parallel on the CPU. It accepts 1 to 256 workers and defaults to 1. Output stays in match order.

Run `vanity-generator help sol` for all options. The [GPU selection rules](README.md#gpu-selection), dashboard, `--duration` and `--log` work as for the other generators.

The GPU receives fresh random bytes for each candidate. Mnemonic mode also sends the BIP39 salt containing the passphrase. The CPU re-derives and verifies each match before export. Both backends clear their input and mnemonic parameter buffers after each batch. CUDA also attempts a final sweep of free video memory unless you pass `--no-gpu-sweep`. Drivers may retain copies outside the program's control. See [SECURITY.md](SECURITY.md).

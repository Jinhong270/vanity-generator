# TON wallets

`vanity-generator ton` derives addresses for new [TON wallet contracts](https://docs.ton.org/contracts/standard/wallets/comparison) on workchain 0. The default is a V5R1 mainnet wallet with a non-bounceable address starting with `UQ`. The generator runs locally on CUDA or OpenCL. It needs no RPC endpoint, network connection or existing wallet.

## Generate and verify

```powershell
.\vanity-generator.exe ton "UQA*88" --output ton.secret --hide-secret
.\vanity-generator.exe verify ton ton.secret
```

This searches for an address starting with `UQA` and ending in `88`. Omit the pattern for a random address. Use a new file for a single result or add `--count 3` to append three matches. The verifier prints the address it derives from each saved key. For one wallet, add `--expect <address>` to compare the entire friendly address.

**Both text and JSON files contain unencrypted signing keys.** Use `--hide-secret` to keep secrets out of the console. Store exports privately. [`verify ton`](README.md#offline-verification) runs locally on the CPU. For an independent check, run `python tools/verify_ton.py ton.secret` with the bundled `verify_eth.py` and `verify_onion.py` in the same directory as the script.

## Wallet and address format

Select `--wallet v5r1` (default) or `--wallet v4r2`. The wallet version and ID determine the initial contract state. A different version can produce a different address from the same signing key. Restore the exported wallet version and network.

| Options | Network | [Friendly address](https://docs.ton.org/foundations/addresses/formats) |
| --- | --- | --- |
| Defaults | Mainnet | `UQ`, non-bounceable |
| `--bounceable` | Mainnet | `EQ`, bounceable |
| `--testnet` | Testnet | `0Q`, non-bounceable |
| `--testnet --bounceable` | Testnet | `kQ`, bounceable |

Changing the bounce flag changes the friendly encoding and its checksum. The raw address stays the same. V5R1 uses the [standard wallet ID](https://github.com/ton-org/ton/blob/master/src/wallets/v5r1/WalletV5R1WalletId.ts) with subwallet number 0, giving 2147483409 on mainnet and 2147483645 on testnet. [V4R2](https://github.com/ton-org/ton/blob/master/src/wallets/v4/WalletContractV4.ts) uses 698983191 on both networks. The testnet flag applies to both versions.

## Patterns

Match the full 48-character URL-safe Base64 string, including the two-character tag and CRC16 checksum. Workchain 0 restricts the third character to `A`, `B`, `C` or `D`. The remaining alphabet includes uppercase and lowercase letters, digits, `-` and `_`. Matches are case-sensitive by default.

| Example | Matches |
| --- | --- |
| `ton UQB` or `ton --prefix UQB` | Starts with `UQB` |
| `ton --wallet v4r2 --bounceable "EQC*7"` | V4R2 address starting with `EQC` and ending in `7` |
| `ton --testnet --suffix _9` | Testnet address ending in `_9` |
| `ton --suffix=--` | Ends with two hyphens |
| `ton --middle abc` | Contains `abc` at the center, rounded left |
| `ton --prefix UQA --middle B --middle-at 5 --suffix 8` | Starts with `UQA`, has `B` at index 5 and ends in `8` |
| `ton --ignore-case --pattern "*ab"` | Ends in `ab`, `Ab`, `aB` or `AB` |

One run of `*` fills the remaining space, including zero characters. With multiple runs, each `*` occupies one position and the pattern must span 48 characters. Quote patterns in your shell. Use a pattern or the individual parts. Parts cannot overlap. `--middle-at` starts at index 0 and includes the tag. With `--ignore-case`, the program preserves the true case of the address.

The estimate accounts for the tag, the third character and the checksum. For example, `UQA*8` takes about 256 addresses per match on average. A checksum conflict in a fully specified address is rejected before search. Estimates assume uniformly distributed account IDs and cannot guarantee a match.

## Keys and recovery phrases

The default `--mode key` starts each wallet from an independent, random 32-byte Ed25519 seed. Choose `--mode mnemonic` for a recovery phrase. The [TON mnemonic schemes](https://docs.ton.org/contracts/standard/wallets/mnemonics) use different derivation rules, even with the same English word list.

| Mnemonic options | Scheme | Recovery |
| --- | --- | --- |
| `--mode mnemonic` | Native TON, 24 words | TON seed validation and PBKDF2-HMAC-SHA512 with 100,000 rounds |
| `--mode mnemonic --words 12` | BIP39, 12 words | SLIP-0010 Ed25519 at `m/44'/607'/0'` |
| `--mode mnemonic --mnemonic-type bip39 --words 24` | BIP39, 24 words | Same path as 12 words |

```powershell
.\vanity-generator.exe ton --mode mnemonic --output recovery.secret --hide-secret
.\vanity-generator.exe verify ton recovery.secret
.\vanity-generator.exe ton --mode mnemonic --words 12 --ask-passphrase --output bip39.secret --keypair ton.keypair.json --hide-secret
.\vanity-generator.exe verify ton bip39.secret --ask-passphrase
.\vanity-generator.exe verify ton ton.keypair.json
```

- `--ask-passphrase` prompts twice during generation and once during verification, without echo. Enter the same TON password or BIP39 passphrase when verifying or restoring. The program accepts up to 255 printable ASCII characters. Passing it with `--passphrase` may expose it in shell history or process listings.
- Native TON uses its own seed checks. The [TON SDK](https://github.com/ton-org/ton-crypto/blob/master/src/mnemonic/mnemonic.ts) also checks the password marker for a password-enabled phrase. `--mnemonic-type ton` requires 24 words. Native searches count only valid phrases that reached address matching.
- The text record identifies the derivation scheme. Use wallet software that supports that scheme, wallet version, network and optional password. Verify the full restored address. Keep the password separately. It is never saved and does not encrypt the exported key.
- `--output` appends a friendly address, raw address, wallet version, network, public key and private key for every match. Mnemonic mode also saves the derivation scheme and phrase. Keep batches with different passwords in separate files.
- `--keypair` creates one new JSON file with `wallet`, `network`, `address`, `rawAddress`, `publicKey` and `secretKey`. The file uses the generator's JSON schema and omits the phrase. In both formats the secret key is 128 hexadecimal characters encoding the seed followed by the public key, as used by `@ton/crypto`.
- `--keypair` requires `--count 1`. Only mnemonic mode allows both export options together. With `--hide-secret`, use `--output` for a mnemonic or either file option for key mode. Use separate paths for each export and the telemetry log.

## GPU and runtime

Set `--threads` from 1 to 256 to limit the number of CPU workers that verify a batch of matches. The default uses the available hardware threads, up to 256. Results are saved in the order found.

Run `vanity-generator help ton` for [GPU selection](README.md#gpu-selection), dashboard, pause, duration and logging options. Both backends run known-answer tests before searching. OpenCL loads a [cached kernel](README.md#opencl-kernel-cache) when available and builds it from source otherwise. The search timer starts after initialization and self-tests.

The CPU re-derives each match before export. The GPU receives random seeds or phrase entropy and any padded password data. Both backends clear their input, password and intermediate seed buffers. CUDA attempts a final sweep of free device memory unless you pass `--no-gpu-sweep`. See [SECURITY.md](SECURITY.md) for limitations.

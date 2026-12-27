# Tor onion addresses: `vanity-generator onion`

You can also use `vanity-generator tor` with the same options. For example, `vanity-generator tor --prefix hello` and `vanity-generator onion --prefix hello` request the same prefix. Both `help tor` and `tor --help` show the command reference.

`vanity-generator onion` searches for a Tor v3 onion service address that starts, contains and/or ends with the characters you choose. Every match is saved as a ready to use `HiddenServiceDir`, so the address is yours as soon as you copy the folder to your Tor service. It uses the same GPU search design, the same safety measures and many of the same options as `eth` and `tron`.

An address is 56 base32 characters followed by `.onion`. The characters encode 35 bytes: the 32 byte Ed25519 public key of the service, a 2 byte checksum (the first two bytes of `SHA3-256(".onion checksum" | public key | 0x03)`) and the version byte `0x03`.

```
vanity-generator onion --prefix hello
vanity-generator onion "tor*" --output keys --count 5
vanity-generator onion --prefix my --suffix aad
vanity-generator onion --prefix abc --middle def --middle-at 20
```

Nothing secret is printed to the console. Each match is written to `<output>/<address>.onion/` and the console only shows the address and the folder.

## Patterns

A pattern is matched against the 56 characters in front of `.onion`. It consists of the base32 characters `a` to `z` and `2` to `7`, and `*`. A single run of `*` is stretched to fill the 56 characters; a pattern with several `*` groups must be exactly 56 characters long and each `*` then stands for one character. Put patterns that contain `*` in quotes. Upper case is accepted and a trailing `.onion` is ignored.

| You want | Command |
| --- | --- |
| starts with `hello` | `onion "hello*"` or `onion --prefix hello` |
| ends with `aad` | `onion "*aad"` or `onion --suffix aad` |
| both | `onion "my*aad"` or `onion --prefix my --suffix aad` |
| characters in the middle, centered | `onion --middle abc` |
| characters in the middle, at a position | `onion --middle abc --middle-at 20` |
| start, middle and end | `onion --prefix my --middle abc --middle-at 20 --suffix aad` |
| a full 56 character template | `onion "my******************abc******************************aad"` |

`--middle-at` counts the 56 characters starting at 0.

Things that follow from the address format:

- Base32 has no `0`, `1`, `8` and `9`. They never appear in an address and are rejected in a pattern.
- The last character of every v3 address is `d`, and the one before it is `a`, `i`, `q` or `y` (they come from the version byte). A pattern that fixes these characters has to respect that, so a suffix always ends with `ad`, `id`, `qd` or `yd`. A pattern that no address can match is rejected at start-up instead of searching forever.
- The first 51 characters depend only on the public key. The characters from position 51 on also contain the checksum.

## Options

| Option | Description |
| --- | --- |
| `--pattern <text>` | address pattern, may also be given as the first argument |
| `--prefix <text>`, `--middle <text>`, `--suffix <text>` | alternative to `--pattern` |
| `--middle-at <n>` | position of the first middle character, 0 to 55, default centered |
| `--output <dir>` | folder that receives one `<address>.onion` directory per match, default `onion-keys` |
| `--count <n>` | number of matches to find, default 1 |
| `--device <n>` | GPU index, default 0. See [GPU selection](README.md#gpu-selection) |
| `--opencl` | Select OpenCL explicitly |
| `--force` | Allow `--opencl` when CUDA is available or missing on NVIDIA |
| `--threads <n>` | CPU threads for generating start keys, default all |

The display options of the dashboard (`--ui`, `--refresh`, `--no-color`, `--ascii`, `--unicode`, `--voltage`, `--duration`, `--log`) work as for the other commands. Press `Ctrl+C` or `q` to stop.

`onion` has no `--hide-secret` option because it never prints a secret: the keys go to the output folder only.

The output folder is created if it does not exist (its parent folder must exist), and the program checks at start-up that it can write there, so a wrong path does not cost you a long search.

## Output

```
=== match 1 ===
address     : <56 characters>.onion
saved to    : onion-keys/<56 characters>.onion
```

The folder of a match contains the three files that Tor keeps in a `HiddenServiceDir`:

| File | Content |
| --- | --- |
| `hs_ed25519_secret_key` | 96 bytes: the 32 byte header `== ed25519v1-secret: type0 ==`, then the 64 byte expanded secret key (the clamped scalar and a random 32 byte signing prefix) |
| `hs_ed25519_public_key` | 64 bytes: the 32 byte header `== ed25519v1-public: type0 ==`, then the 32 byte public key |
| `hostname` | the address followed by a newline |

The program creates directories with mode `0700` and files with mode `0600` on Linux. On Windows the access list contains only your user account. Each match needs a new folder and three new files. If a write fails, the search stops with an error and never prints the secret key. Check for an incomplete folder before using any output from a failed run.

There is no seed or recovery phrase for an onion key. The `hs_ed25519_secret_key` file is the key: back it up, and treat anyone who can read it as the owner of the address.

The match folders (`*.onion/`), the default `onion-keys/` folder and `hs_ed25519_secret_key` files are in `.gitignore`, wherever you put them inside the repository. Never commit generated keys to Git.

## Using the result

Copy the three files into the `HiddenServiceDir` of your Tor service. On Debian or Ubuntu, for example:

```
sudo mkdir -p /var/lib/tor/my_site
sudo cp onion-keys/<address>.onion/* /var/lib/tor/my_site/
sudo chown -R debian-tor:debian-tor /var/lib/tor/my_site
sudo chmod 700 /var/lib/tor/my_site
sudo chmod 600 /var/lib/tor/my_site/hs_ed25519_secret_key
```

and point `torrc` at it (the Tor user is `debian-tor` on Debian and Ubuntu and `tor` on most other systems):

```
HiddenServiceDir /var/lib/tor/my_site/
HiddenServicePort 80 127.0.0.1:8080
```

Restart Tor. The `hostname` file that Tor keeps in that folder must show the address you generated. On Windows, copy the files to the folder that `HiddenServiceDir` names in the `torrc` of your Tor Expert Bundle.

Use [`verify onion`](README.md#offline-verification) with the service directory containing both key files and `hostname`. Replace `YOUR_ADDRESS` with the 56-character name. The command checks the headers, the relationship between the keys and the hostname.

```
vanity-generator verify onion onion-keys/YOUR_ADDRESS.onion --expect YOUR_ADDRESS
```

For an independent offline check, `tools/verify_onion.py` recomputes the public key and address without displaying the secret key.

```
python tools/verify_onion.py onion-keys/<address>.onion
python tools/verify_onion.py onion-keys/<address>.onion --expect <address>
```

The strongest check is Tor itself: when Tor starts with a `HiddenServiceDir` that only contains `hs_ed25519_secret_key`, it recomputes the public key and the `hostname` file from it. The result of this program was checked that way with Tor 0.4.9: Tor accepted the folders unchanged, and recomputed exactly the same addresses and public key files.

A vanity prefix is not a proof of identity. Anyone can generate another address with the same first characters (a prefix of seven or eight characters needs only 3.4e10 to 1.1e12 candidates, see the difficulty table below), so always compare the complete address before you trust it.

## Difficulty

Every fixed character multiplies the expected work by 32, so the expected number of candidates per match is `32^n` for `n` fixed characters. The last two characters of an address are special: the second to last one is one of only four letters and carries just two bits, and the last one is always `d` and costs nothing.

| Fixed characters | As a prefix | As a suffix, including the final `ad`, `id`, `qd` or `yd` |
| --- | --- | --- |
| 2 | 1.0e3 | 4 |
| 3 | 3.3e4 | 1.3e2 |
| 4 | 1.0e6 | 4.1e3 |
| 5 | 3.4e7 | 1.3e5 |
| 6 | 1.1e9 | 4.2e6 |
| 7 | 3.4e10 | 1.3e8 |
| 8 | 1.1e12 | 4.3e9 |
| 9 | 3.5e13 | 1.4e11 |
| 10 | 1.1e15 | 4.4e12 |

A prefix and a suffix multiply, and characters in the middle cost 32 each. The program computes the exact figure for your pattern and shows it at start-up and in the dashboard together with the expected time per match. Each additional character makes the search 32 times longer, so use the estimate of the dashboard to decide how far to go.

## How the search works

An Ed25519 public key is the point `A = a * B` for a secret scalar `a`. Because the address is just a function of `A`, the search can walk along the curve instead of starting from scratch for every candidate:

1. The CPU draws a random clamped scalar `a0` for every GPU lane from the operating system CSPRNG and computes the point of its start with an independent Ed25519 implementation.
2. The GPU adds multiples of `8 * B` to that point, which corresponds to the scalars `a0 + 8`, `a0 + 16`, and so on (they stay valid clamped scalars). A batch of 513 neighbouring candidates shares one field inversion, and by adding and subtracting each multiple the two results share most of their work.
3. For a prefix the GPU only needs the `y` coordinate of a point, which holds the first characters of the address. The sign of `x` is computed only for the rare candidates that pass the other bits, and the checksum characters only cost a SHA3-256 for candidates that already match everything before them.
4. A hit is turned into a private scalar on the CPU (`a0` plus the offset), the public key and the address are recomputed with the independent implementation and the address text is compared with your pattern before anything is saved.

## Security

The `onion` command shares the security model of the other commands; see [SECURITY.md](SECURITY.md), in particular "Randomness and the Profanity flaw", "Memory handling" and the section on `onion`. Specific to `onion`:

- The GPU only ever holds public points, the pattern and a table of multiples of `8 * B`. Private scalars stay in locked, wipe-on-free CPU memory.
- Every lane starts from its own fresh random scalar and is retired after its first match, so two saved keys are never related by a small offset. The second half of the expanded secret key (the signing nonce prefix) is drawn fresh for every saved key.
- Every GPU hit is recomputed on the CPU with a separate Ed25519 implementation and a separate SHA3-256 and base32 path.
- At every start the program runs known-answer tests: SHA3-256 vectors, an RFC 8032 Ed25519 vector, real onion addresses, pattern parsing and the incremental key search with known start keys, on the CPU and then on the GPU with the real kernel. If any check fails the program stops.
- The program makes no network requests. Tor is not needed to generate keys.

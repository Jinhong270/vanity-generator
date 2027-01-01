# vanity-generator

GPU-accelerated vanity generator for **OpenPGP (GnuPG) keys**, **Ethereum addresses**, **TRON addresses**, **Solana addresses**, **TON addresses** and **Tor onion addresses**, with a live dashboard that shows search speed, board power, GPU voltage and energy efficiency. Command line only. Supports CUDA on NVIDIA GPUs and OpenCL on GPUs from AMD, Intel, NVIDIA and other vendors.

Current version **[v1.8.0](https://github.com/Jinhong270/vanity-generator/releases/tag/v1.8.0)** for Linux and Windows x64. Run `vanity-generator --version` to check your build. See [CHANGELOG.md](CHANGELOG.md) for the version history.

The same executable can [verify results offline](#offline-verification) and [benchmark your GPU](#gpu-benchmarks). Both features work without Python.

| Command | What it does |
| --- | --- |
| `vanity-generator gpg` | Generates an Ed25519 OpenPGP key (GnuPG compatible) whose fingerprint starts and/or ends with the digits you choose |
| `vanity-generator eth` or `ethereum` | Generates an Ethereum address with the digits you choose at the start, in the middle and/or at the end, from a private key or from a BIP39 recovery phrase. See [ETHEREUM.md](ETHEREUM.md) |
| `vanity-generator tron` | Generates a TRON address with the characters you choose at the start, in the middle and/or at the end, from a private key or from a BIP39 recovery phrase. See [TRON.md](TRON.md) |
| `vanity-generator sol` or `solana` | Generates an Ed25519 keypair from a random seed or a 12- or 24-word BIP39 recovery phrase. Supports address patterns and Solana CLI JSON export. See [SOLANA.md](SOLANA.md) |
| `vanity-generator ton` | Generates V5R1 or V4R2 TON wallet addresses from Ed25519 keys, native TON phrases or BIP39 phrases. See [TON.md](TON.md) |
| `vanity-generator onion` or `tor` | Generates a Tor v3 onion service key whose address starts, contains and/or ends with the characters you choose, saved as a ready to use `HiddenServiceDir`. See [ONION.md](ONION.md) |
| `vanity-generator monitor` | Shows a live hardware view of the GPU (board power, voltage, temperature, clocks, load, memory) without running a search |
| `vanity-generator verify <coin>` | Checks Ethereum, TRON, Solana, TON or Tor onion results on the CPU |
| `vanity-generator --benchmark` or `-b` | Measures throughput or latency for one or more GPU workloads |

```
vanity-generator help            overview of the commands
vanity-generator gpg --help      options of the GPG generator
vanity-generator eth --help      options of the Ethereum generator
vanity-generator tron --help     options of the TRON generator
vanity-generator sol --help      options of the Solana generator
vanity-generator ton --help      options of the TON generator
vanity-generator onion --help    options of the onion generator
vanity-generator monitor --help  options of the hardware monitor
vanity-generator verify --help   supported inputs and address checks
vanity-generator -b --help       benchmark cases, timing and comparison options
vanity-generator --devices       list all OpenCL and CUDA devices
vanity-generator --version       print the version
```

Aliases also work with help. Try `vanity-generator help ethereum` or `vanity-generator tor --help`.

## Quick start

Download the [Linux x64 tarball](https://github.com/Jinhong270/vanity-generator/releases/download/v1.8.0/vanity-generator-v1.8.0-linux-x64.tar.gz) or [Windows x64 ZIP](https://github.com/Jinhong270/vanity-generator/releases/download/v1.8.0/vanity-generator-v1.8.0-win-x64.zip). Compare the archive's SHA-256 with the [release checksums](https://github.com/Jinhong270/vanity-generator/releases/download/v1.8.0/SHA256SUMS) before extracting it. Both archives include the executable, documentation and Python verification tools.

On Linux, run these commands from the folder containing the tarball and `SHA256SUMS`.

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf vanity-generator-v1.8.0-linux-x64.tar.gz
cd vanity-generator-v1.8.0-linux-x64
./vanity-generator --version
./vanity-generator --devices
```

Use `./vanity-generator` on Linux or `.\vanity-generator.exe` in Windows PowerShell when running from the extracted directory. Quote patterns containing `*` so the shell passes them through unchanged. See [Requirements](#requirements) for drivers and [Build](#build) to compile from source.

Use a trusted local directory and let the program create separate files for keys and telemetry. It only appends to private, single-link files owned by your account. A failed export stops the search with an error and keeps the unsaved secret off the console. Use `--hide-secret` to suppress secrets on successful exports too.

```
vanity-generator ethereum 0xAbC --output vanity.secret --hide-secret
vanity-generator eth --prefix 0x88 --suffix 66 --output vanity.secret --hide-secret
vanity-generator eth --mode mnemonic --words 24 --ask-passphrase "*CAFE" --output vanity.secret --hide-secret
vanity-generator tron --suffix 8888 --output vanity.secret --hide-secret
vanity-generator sol "A*88" --keypair wallet.keypair.json --hide-secret
vanity-generator ton "UQA*88" --output ton.secret --hide-secret
vanity-generator tor --prefix hello --output onion-keys
vanity-generator gpg --prefix 8888 --suffix 6666 --uid "Alice <alice@example.org>" --output alice.asc --hide-secret
vanity-generator monitor
```

## Offline verification

Run `verify` on a trusted machine. It checks the result locally without a GPU, network connection or Python installation. For Ethereum and TRON, enter the secret at the prompt or pass the name of a text export. Keep private keys and phrases off the command line.

```powershell
.\vanity-generator.exe verify eth
.\vanity-generator.exe verify ethereum key --expect 0xYOUR_ADDRESS
.\vanity-generator.exe verify tron mnemonic --expect YOUR_TRON_ADDRESS
.\vanity-generator.exe verify tron vanity.secret
.\vanity-generator.exe verify sol wallet.keypair.json
.\vanity-generator.exe verify solana recovery.secret --ask-passphrase
.\vanity-generator.exe verify ton ton.secret
.\vanity-generator.exe verify onion .\onion-keys\YOUR_ADDRESS.onion
```

- `eth` and `tron` detect a private key or BIP39 phrase at the prompt. You can also specify `key` or `mnemonic`. For a phrase, enter the original passphrase or press Enter for none. Input stays hidden unless you choose `--visible`. Only `--show-key` prints a derived private key.
- `sol` and `ton` accept text exports and JSON keypairs. Text verification checks the saved phrase, path or scheme, keypair and address. TON also checks the wallet version, network, public key, raw address and friendly address. JSON contains the keypair without the phrase.
- `onion` (alias `tor`) takes the service directory containing `hs_ed25519_secret_key`, `hs_ed25519_public_key` and `hostname`. The expected address can include or omit `.onion`.
- For a protected text export, add `--ask-passphrase` and enter the password once. All marked records in that file must use the same password. The generator and verifier accept up to 255 printable ASCII characters. `--passphrase` can expose a password in shell history.

Wallet files can be up to 64 MiB. The verifier checks every record before printing addresses. Add `--expect` for a single result to get `MATCH` or `MISMATCH`. Ethereum and onion comparisons ignore case. A phrase can derive a valid address with a different passphrase, so provide the expected address to confirm recovery. The exit code is `0` on success, `1` for invalid data, an unreadable file or a mismatch, and `2` for a usage error.

The built-in check shares the generator's CPU routines. Keep the [Python verifiers](tools) together for an independent offline check. For OpenPGP use GnuPG.

## GPU benchmarks

Both `--benchmark` and `-b` work before or after a generator name. Omit the name to run all 12 throughput cases. The default is one ten-second search per case on the automatically selected backend. Allow extra time for initialization and self-tests.

```powershell
.\vanity-generator.exe -b
.\vanity-generator.exe eth --benchmark --duration 30s --log bench.csv
.\vanity-generator.exe -b tron --mode mnemonic --words 24 --runs 3
.\vanity-generator.exe --benchmark --case sol --case ton-native --backend both --seconds 15 --csv
.\vanity-generator.exe -b --latency --backend opencl --runs 5
```

| Cases | Measurement |
| --- | --- |
| `eth`, `tron`, `tron-prefix`, `sol`, `ton`, `onion`, `gpg` | Key or fingerprint search with a fixed pattern. TRON defaults to a suffix. |
| `eth-bip39`, `tron-bip39`, `sol-bip39`, `ton-bip39` | 12-word BIP39 searches |
| `ton-native` | Completed addresses from valid native TON phrases |

Use `--device` to select the GPU. `--backend` accepts `auto`, `cuda`, `opencl` or `both`. The explicit OpenCL benchmark uses `--opencl --force`. `--runs` reports the median and `--csv` includes the individual samples. Use `--log` for telemetry from a single throughput run. `--latency` times startup through export and exit for the six basic commands after a warmup. Press Ctrl+C to stop.

Each run launches the selected executable in a private temporary working directory. Test keys are discarded and the benchmark removes its temporary OpenCL cache on exit. See [Comparing two builds](#comparing-two-builds) to compare versions.

## GPU selection

The Linux and Windows x64 releases include both CUDA and OpenCL. Use the same executable for `gpg`, `eth`, `tron`, `sol`, `ton` and `onion`, including aliases and the Ethereum, TRON, Solana and TON mnemonic modes. The device line shows which backend is running.

Run `vanity-generator --devices` to list every device reported by OpenCL and CUDA. A GPU supported by both appears in both groups. Each group has its own indices starting at 0. Use the OpenCL indices with `--opencl --device <n>`. The marker `[-]` identifies OpenCL devices that cannot be selected, including CPUs and incompatible GPUs.

| Hardware and driver | Default | `--opencl` | `--opencl --force` |
| --- | --- | --- | --- |
| NVIDIA with working CUDA | CUDA | Stops and explains how to override CUDA | OpenCL |
| NVIDIA with missing or unusable CUDA | Stops with a driver installation hint | Same installation hint | OpenCL |
| GPU without CUDA support | Announces the fallback and uses OpenCL | OpenCL | OpenCL |

```
vanity-generator eth 0xAbC --output vanity.secret --hide-secret
vanity-generator eth 0xAbC --opencl --force --output vanity.secret --hide-secret
vanity-generator --opencl --force onion --prefix abc --output onion-keys
```

- `--device <n>` starts at 0. Automatic mode keeps CUDA indices first and appends non-NVIDIA OpenCL GPUs. If CUDA reports no devices, indices follow OpenCL GPU enumeration. When this build lacks a compatible CUDA kernel, the program looks for the same GPU in OpenCL.
- `--opencl` uses OpenCL GPU indices across platforms. On a mixed system with working CUDA, add `--force` even if the OpenCL index belongs to a different vendor. `--force` alone is an error.
- OpenCL needs a GPU driver with an OpenCL C 1.2 compiler. Only GPUs can run a search.
- `--opencl --force` skips CUDA detection. An OpenCL GPU and all normal self-tests are still required. The program stops on a failed self-test.
- `monitor` reads NVIDIA hardware sensors through NVML. OpenCL searches still show progress and speed without sensors. On NVIDIA, OpenCL telemetry is enabled only when the driver provides a matching PCI bus ID.

### OpenCL kernel cache

The first OpenCL search compiles the selected kernel from the embedded source and saves it in `./kernels/` under the **current working directory**. Launching the executable from a different directory gives that directory its own cache. This applies to `--opencl`, `--opencl --force` and automatic OpenCL fallback. CUDA runs leave the folder alone.

On the next compatible run, `OpenCL: loaded cached kernel` confirms reuse. Changing the search pattern does not require a new build. A different kernel, build option, GPU or driver gets a separate cache entry. Startup self-tests still run every time.

Each `opencl-*.bin` contains compiled code and a checksum. Linux uses a private directory (mode `0700`) and files (mode `0600`). Windows protects the checksum with DPAPI. Use a trusted working directory. If a file is damaged or the driver rejects it, the program rebuilds from source. A search can still run when the cache cannot be written. To force a rebuild, close the program and delete its `opencl-*.bin` files from `./kernels/`.

## Measured performance

We compared the Windows x64 release executables for v1.7.3 and v1.7.4 on one NVIDIA GeForce RTX 5060 Ti (8 GB, driver 621.47) with an Intel Core Ultra 5 225F running Windows 11. Both backends used the same GPU and built-in patterns.

| Key search | CUDA throughput change | OpenCL throughput change |
| --- | ---: | ---: |
| Solana | +16.3% | +27.2% |
| TON | +18.5% | +22.8% |
| Ethereum | +7.4% | +3.4% |
| TRON suffix | +3.7% | +2.3% |
| TRON prefix | +2.9% | +6.3% |
| Tor onion | +7.9% | +7.7% |

Solana keypairs use the median of five 10-second searches per build and backend, alternating the order. The other rows are single runs per build and backend, with 15 seconds for native TON and 3 seconds for each remaining workload. Single runs are indicative. In particular, a native TON batch still in progress at the time limit does not count toward the rate. See the [v1.7.4 release notes](https://github.com/Jinhong270/vanity-generator/releases/tag/v1.7.4) for rates, mnemonic workloads and end-to-end timings. [Compare two builds](#comparing-two-builds) to measure your GPU.

## Dashboard

In an interactive terminal the generators draw a live panel under their output instead of a single progress line. The panel is redrawn in place, and every match is printed above it, so keys stay in the scrollback and never appear on the panel itself.

Example of the overview (the numbers are made up, the layout is real):

```
 vanity-generator v1.8.0 · eth · private key                              00:04:12  ● RUNNING
 NVIDIA GeForce RTX 5090 · CUDA sm_120 · 170 SM · 32 GB · PCIe Gen5 x16 · driver 581.42
 ───────────────────────────────────────────────────────────────────────────────────────────────
 SPEED       1.84 GH/s    ▅▆▇██▇▇██▇█▇▇▇█████▇██▇██▇██  avg 1.82 GH/s · peak 1.91 GH/s
 POWER       412 W        ████████████████████████░░░░░  72% of 575 W limit
 VOLTAGE     0.912 V      ▄▄▄▅▅▄▄▄▄▅▅▅▄▄▄▄▅▅▄▄▄▄▅▅▅▄▄▄▄  min 0.890 · max 0.950 V
 EFFICIENCY  4.46 MH/J    ▅▆▇██▇▇██▇█▇▇▇█████▇██▇██▇██  avg 4.41 MH/J · best 4.52 MH/J
 TEMPERATURE 64°C         ████████████████░░░░░░░░░░░░  slowdown at 87°C · fan 52%
 CLOCKS      SM 2850 MHz  MEM 14001 MHz  LOAD 100%  PSTATE P0
 THROTTLE    none
 ───────────────────────────────────────────────────────────────────────────────────────────────
 SEARCH      checked 4.12T · found 0/1 · expect 4.29G per match
 ETA         mean 2.3 s · median 1.6 s · 90% within 5.3 s
 ───────────────────────────────────────────────────────────────────────────────────────────────
 1 Overview  2 Hardware  3 Search  h Help   p pause   q quit
```

| View | Key | Shows |
| --- | --- | --- |
| Overview | `1` | speed, board power, GPU voltage, efficiency, temperature, clocks, throttling and search progress |
| Hardware | `2` | now, minimum, average and maximum of every sensor, power limit, throttle reasons, PCIe link, energy used |
| Search | `3` | pattern, difficulty, work done, time to the next match, the matches found and notes |
| Help | `h` | keys and the meaning of the numbers |

Other keys: `Tab` and the arrow keys switch views, `p` pauses and resumes the search (the GPU idles while paused and the paused time is not counted), `q` quits. `Ctrl+C` works as well. The header shows the version, the running time, and `/ time` when `--duration` is set.

The panel needs a terminal of at least 50 columns and 8 rows and adapts to the size: wide terminals get sparklines and bars, a terminal shorter than 17 rows gets a compact overview. When stderr is not a terminal (a pipe or a file) or with `--ui plain`, the program prints the classic progress line instead, now with power, voltage and efficiency when they are known. That line is refreshed once a second on a terminal and printed every 10 seconds when stderr is redirected.

### What the numbers mean

- **Speed** is the number of candidates checked per second (H/s). A candidate is one private key (`eth` and `tron`, key mode), one Ed25519 seed (`sol` and `ton`, key mode), one recovery phrase (`eth`, `tron`, `sol` and `ton`, mnemonic mode), one fingerprint (`gpg`) or one onion address (`onion`). The TON native mode counts valid phrases after address matching. The panel averages the last three seconds and the summary averages the whole run.
- **Power** is the power of the whole board as reported by the NVIDIA driver (NVML), so memory and fans are included. The bar shows it against the enforced power limit. CPU power is not included.
- **Efficiency** is speed divided by board power, in candidates per joule (H/J). 1 MH/J is the same as 1 MH/s for every watt. The average is the total number of candidates divided by the energy used while the search was running (NVML energy counter, or the integral of the power samples when the GPU has no counter). Efficiency needs the power sensor and shows `n/a` without it.
- **Voltage** is the GPU core voltage. NVML has no voltage call, so the program asks `nvidia-smi -q -d VOLTAGE` for it, which works where the driver reports a voltage (reports show it on several GeForce boards under Linux; on Windows it depends on the driver). Where the driver does not report one, the panel shows `n/a` and says why; it never shows an estimate. `--voltage off` disables the helper process.
- **Throttling** lists why the GPU lowers its clocks right now (for example `power-cap` or `thermal`), and the hardware view also lists what was seen earlier in the run.

Every sensor that the driver does not provide shows `n/a`; the generators work the same without any telemetry.

### Display options

The following options work across all seven commands.

| Option | Description |
| --- | --- |
| `--ui <auto\|dashboard\|plain>` | `auto` (default) uses the dashboard in an interactive terminal and the plain line otherwise |
| `--refresh <ms>` | screen refresh interval, 100 to 5000, default 250 |
| `--no-color` | disable colors (the `NO_COLOR` environment variable is honoured too) |
| `--ascii` | draw with plain ASCII characters only |
| `--unicode` | draw with box and block characters even on a legacy console |
| `--voltage <auto\|off>` | `auto` (default) asks `nvidia-smi` for the GPU voltage, `off` never starts it |
| `--duration <time>` | stop after this running time: seconds, `90s`, `15m`, `2h`, `1d` or `HH:MM:SS` (the exit code is 0) |
| `--log <file>` | append one telemetry row per second as CSV |

Box and block characters are used by default in Windows Terminal, VS Code and terminals with a UTF-8 locale. The legacy Windows console gets ASCII, because some fonts and East Asian code pages draw the box characters double wide; add `--unicode` if yours looks fine.

Run `vanity-generator eth -b --duration 30s --log bench.csv` for a [timed benchmark](#gpu-benchmarks) with a built-in pattern.

### Telemetry log

`--log <file>` appends one row per second. Every run writes its own header line first. The file contains only numbers and never any key material:

```
time_s,speed_hs,avg_speed_hs,power_w,voltage_v,temp_c,fan_pct,sm_mhz,mem_mhz,gpu_util_pct,mem_util_pct,efficiency_hj,energy_j,paused
```

Empty cells mean that the value was not available. `energy_j` is the energy used while the search was running.

### Monitor command

```
vanity-generator monitor [--device <n>] [display options]
```

Shows the hardware view of GPU number `n` (as listed by `nvidia-smi`, default 0) without running a search. It is a quick way to see which sensors your driver reports, including the voltage. Keys: `1` and `2` switch views, `h` shows help, `q` quits.

## Project layout

```
CMakeLists.txt        Linux build with OpenCL and optional CUDA
cmake/                embeds the OpenCL sources listed in vanity-generator.rc
tests/linux_cli.py    Linux command-line tests that run without a GPU
tests/opencl_kernels.cpp  optional compilation check for all ten OpenCL workloads
src/main.cpp          command dispatcher
src/verify/           offline checks for keys, phrases, exported files and onion services
src/benchmark/        throughput, latency and build comparisons
src/common/           shared code: secure memory and random numbers, hashing, pattern parser, console input, formatting,
                      dashboard (session, render, term, telemetry, ui_options), version.h
src/gpg/              OpenPGP generator: Ed25519, key packets, CUDA kernel, command line
src/eth/              Ethereum generator: secp256k1, Keccak-256, BIP39/BIP32, CUDA kernels, command line, self-tests
src/tron/             TRON generator: Base58Check matching, command line, self-tests (shares the search engine of eth)
src/sol/              Solana Ed25519 key generation, SLIP-0010 derivation, Base58 matching, keypair export and self-tests
src/ton/              TON V5R1 and V4R2 wallet addresses, native and BIP39 phrases, pattern matching and self-tests
src/onion/            Tor onion generator: field arithmetic modulo 2^255-19, batch search, key files, CUDA kernel, command line, self-tests
src/opencl/           OpenCL GPU discovery, runtime loading, kernel compilation and dispatch
src/monitor/          NVIDIA hardware monitor command
tools/verify_eth.py   independent verifier for Ethereum results
tools/verify_tron.py  independent verifier for TRON results
tools/verify_solana.py independent verifier for Solana text and JSON keypairs
tools/verify_ton.py   independent verifier for TON addresses, phrases and JSON keypairs
tools/verify_onion.py independent verifier for onion key folders
```

## Requirements

- **Linux x64** uses glibc 2.34 or newer. Use a local filesystem that supports Unix permissions. Under WSL 2, keep outputs in your Linux home directory. A mounted Windows drive may report shared permissions and cause the export to fail.
- **Windows 10/11 x64** needs the Microsoft Visual C++ x64 runtime.
- **CUDA** needs a compatible NVIDIA driver. The release binaries link the CUDA runtime statically, so the CUDA Toolkit is only needed to compile the backend. The Linux package includes native kernels for SM 7.5, 8.0, 8.6, 8.9, 9.0, 10.0 and 12.0, plus PTX for compute capability 12.0. The Windows package targets SM 8.6, 8.9 and 12.0.
- **OpenCL** needs the system loader (`libOpenCL.so.1` on Linux) and a GPU driver with OpenCL C 1.2 support. On Ubuntu and Debian the loader package is `ocl-icd-libopencl1`. CUDA can run without an OpenCL platform.
- **Offline verification** runs on the CPU even when neither GPU backend is available.

## Build

### Linux

Use CMake 3.20 or newer, a C++20 compiler, and the Khronos OpenCL C headers. On Ubuntu or Debian, install `build-essential cmake opencl-c-headers`. From the repository root, build the OpenCL version with the following commands.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/vanity-generator --devices
```

For CUDA and OpenCL, install the NVIDIA CUDA Toolkit and put `nvcc` on your `PATH`. The toolkit can also supply the OpenCL headers. This example targets SM 8.6, 8.9 and 12.0. Set `CMAKE_CUDA_ARCHITECTURES` to the architectures supported by your GPU and toolkit.

```sh
cmake -S . -B build-cuda -DCMAKE_BUILD_TYPE=Release -DVG_WITH_CUDA=ON \
  -DCMAKE_CUDA_ARCHITECTURES="86-real;89-real;120"
cmake --build build-cuda --parallel
./build-cuda/vanity-generator --devices
```

If the headers are outside the default search paths, pass `-DOPENCL_INCLUDE_DIR=/path/to/include` pointing to the parent of `CL/`. The executable embeds the kernels, so it can run outside the source tree. On NVIDIA, use `--opencl --force` with an OpenCL-only build. With Python 3.8 or newer installed at configure time, run `ctest --test-dir build --output-on-failure` or substitute `build-cuda`.

Add `-DVG_TEST_OPENCL=ON` when configuring to test kernel compilation with the installed OpenCL compilers. This test also accepts software OpenCL devices. Actual searches still require a GPU.

### Windows

Use Visual Studio 2026 with the **Desktop development with C++** workload. The project needs the [Khronos OpenCL headers](https://github.com/KhronosGroup/OpenCL-Headers) for both builds. The CUDA Toolkit also supplies these headers.

#### CUDA and OpenCL

Install the NVIDIA CUDA Toolkit 13.x with Visual Studio Integration. Open `vanity-generator.slnx` and build `Release | x64`. MSBuild reads the toolkit version from `CUDA_PATH`. You can specify a version in a Visual Studio Developer PowerShell session.

```powershell
msbuild vanity-generator.vcxproj /p:Configuration=Release /p:Platform=x64 /p:EnableCuda=true /p:CudaVersion=13.4
```

The project targets `sm_86`, `sm_89` and `sm_120`. Edit `CodeGeneration` to add other CUDA architectures.

#### OpenCL only

When the CUDA MSBuild files are missing the project builds without CUDA. To request this explicitly, set `EnableCuda=false` and point `OpenCLIncludeDir` at the folder containing `CL\cl.h` and `CL\cl_ext.h`.

```powershell
msbuild vanity-generator.vcxproj /p:Configuration=Release /p:Platform=x64 /p:EnableCuda=false /p:OpenCLIncludeDir=C:\SDK\OpenCL-Headers
```

This build loads the system OpenCL runtime dynamically. On NVIDIA it asks for a CUDA-enabled build unless you specify `--opencl --force`.

### Checking a build

Run `vanity-generator --version` and `vanity-generator --devices` to check the build and GPU selection. Each search runs known-answer tests on the selected GPU and verifies hits on the CPU. Use [offline verification](#offline-verification) or the [independent Python verifiers](tools) to check exported results.

### Comparing two builds

Supply two trusted Release executables built for the same GPU. Put the baseline first. The comparison runs both executables, alternates their order and defaults to both backends with the median of three ten-second searches in CSV. Use `--backend cuda` or `--backend opencl` to select just one. Both builds must use the same device index on that backend. Redirect the CSV output to a file to keep the individual samples.

On Linux, use absolute paths or relative paths containing a slash. The benchmark resolves both paths before entering the temporary directories.

```sh
./vanity-generator -b ./baseline ./vanity-generator --backend cuda --case eth --runs 3
```

```powershell
.\vanity-generator.exe -b .\baseline.exe .\vanity-generator.exe --seconds 15 --runs 3
.\vanity-generator.exe -b .\baseline.exe .\vanity-generator.exe --backend opencl --case eth --case tron
.\vanity-generator.exe -b .\baseline.exe .\vanity-generator.exe --latency --runs 5
```

Throughput uses the application's average candidates per second, excluding initialization and startup tests. Native TON counts completed addresses, so use longer runs for that case. `--latency` measures elapsed milliseconds for a short search from process start through export and exit, after one warmup per build. Each build has its own temporary working directory so it can reuse compiled OpenCL kernels across runs of the same case. A speedup above 1 means the candidate was faster. Keep the GPU idle between comparisons. Test keys go into separate temporary directories and are discarded.

## Ethereum addresses: `vanity-generator eth`

An Ethereum address is the last 20 bytes of the Keccak-256 hash of the public key, written as 40 hexadecimal digits after `0x`. The commands `eth` and `ethereum` accept the same options. See [ETHEREUM.md](ETHEREUM.md) for examples and verification.

### Modes

| Mode | Every candidate is | Use it when |
| --- | --- | --- |
| `--mode key` (default) | an independent random private key | you only need the private key; this is by far the fastest mode |
| `--mode mnemonic` | a random BIP39 recovery phrase of 12 or 24 words, optionally with a passphrase | you want a normal wallet backup; the address is the first account at `m/44'/60'/0'/0/0` |

Mnemonic mode is much slower than key mode because every candidate needs a full BIP39 seed derivation (PBKDF2-HMAC-SHA512 with 2048 iterations) and three secp256k1 multiplications for the BIP32 path, while key mode only needs one point addition and one Keccak-256 per candidate.

Mnemonic options:

- `--words 12` or `--words 24` selects the phrase length (128 or 256 bits of entropy).
- `--ask-passphrase` asks for an optional BIP39 passphrase ("25th word") without echo. `--passphrase <text>` does the same from the command line, but the text may end up in your shell history and in process listings, so prefer `--ask-passphrase`. Only printable ASCII is accepted, because other characters would need Unicode NFKD normalization, which is not implemented, and could give a different wallet in other software.
- The passphrase is never written to the output file. Without it the recovery phrase leads to a different, empty wallet, so keep it safe. Make sure that the wallet you use supports a BIP39 passphrase before you rely on it: hardware wallets usually do, while some software wallets (MetaMask, at the time of writing) have no passphrase field.

### Patterns

A short string of hexadecimal digits matches the beginning of the address. You can include `0x` or `0X` at the start of a positional pattern, `--pattern` or `--prefix`. The marker takes up none of the 40 digits. Give at least one digit after it and omit the marker from `--middle` and `--suffix`.

Quote patterns containing `*`. A single run of `*` fills the remaining positions. With several groups of `*`, supply exactly 40 characters after the optional marker. Each `*` then stands for one digit.

| You want | Command |
| --- | --- |
| starts with `0x8888` | `ethereum 0x8888`, `eth "8888*"`, `eth --prefix 0x8888` or `eth --prefix 8888` |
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
- Every letter in a case-sensitive pattern halves the chance of a match, so each one doubles the expected work. The Search view of the dashboard shows the number of letters and the resulting expected work.

### Options

| Option | Description |
| --- | --- |
| `--pattern <text>` | address pattern, may also be given as the first argument |
| `--prefix <hex>`, `--middle <hex>`, `--suffix <hex>` | alternative to `--pattern` |
| `--middle-at <n>` | position of the first middle digit, 0 to 39, default centered |
| `--case-sensitive` | also match the case of the pattern letters against the EIP-55 checksum casing, default off |
| `--mode <key\|mnemonic>` | candidate type, default `key` |
| `--words <12\|24>` | phrase length, default 12 (mnemonic mode) |
| `--passphrase <text>` | BIP39 passphrase (mnemonic mode), visible in shell history and process listings |
| `--ask-passphrase` | ask for the BIP39 passphrase without echo (mnemonic mode) |
| `--count <n>` | number of matches to find, default 1 |
| `--device <n>` | GPU index, default 0. See [GPU selection](#gpu-selection) |
| `--opencl` | Select OpenCL explicitly |
| `--force` | Allow `--opencl` when CUDA is available or missing on NVIDIA |
| `--threads <n>` | CPU threads for generating start keys (key mode), default all |
| `--output <file>` | append the results, including the secrets, to this file (created readable by your user only) |
| `--hide-secret` | do not print secrets to the console, needs `--output` |
| `--no-gpu-sweep` | Skip the final CUDA memory sweep in mnemonic mode. See [SECURITY.md](SECURITY.md) |

The display options of the dashboard are listed above. Press `Ctrl+C` or `q` to stop.

Examples:

```
vanity-generator eth --prefix 8888 --suffix 6666 --output vanity.secret --hide-secret
vanity-generator eth --prefix 888 --middle DEAD --middle-at 18 --suffix 666 --count 3
vanity-generator eth --case-sensitive --prefix AbC --suffix dEf --output vanity.secret --hide-secret
vanity-generator eth --mode mnemonic --words 12 "*CAFE" --output vanity.secret
vanity-generator eth --mode mnemonic --words 24 --ask-passphrase --prefix 8888 --output vanity.secret --hide-secret
vanity-generator eth --prefix 8888 --duration 15m --log run.csv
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

Name output files `*.secret` (or `*.asc`, `*.gpg`): these names are in `.gitignore`. Never commit generated keys to Git, and delete the file after you have stored the key in your wallet. On Windows a new output file gets an access list that only contains your user account and is excluded from content indexing; on Linux it is created with mode `0600`.

### Using the result

- Key mode: import the private key into your wallet ("Import account" in MetaMask and most wallets).
- Mnemonic mode: import the recovery phrase into a wallet that derives its first account at `m/44'/60'/0'/0/0` (MetaMask and Trust Wallet do, for example). A wallet that uses another derivation path shows different addresses; the vanity address is always the one at `m/44'/60'/0'/0/0`.

Before you put funds on a vanity address, check it with an independent implementation on an offline machine. `tools/verify_eth.py` is a self-contained Python script (no third-party packages, no network) that recomputes the address from a private key or a recovery phrase:

```
python tools/verify_eth.py key --expect 0x<address>
python tools/verify_eth.py mnemonic --expect 0x<address>
```

For a recovery phrase the script does not print the derived private key unless you add `--show-key`. Python cannot wipe its memory, so run the script on an offline machine and close the terminal afterwards.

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

The expected time is that number divided by the speed of your GPU, which the dashboard measures and shows together with the expected time per match. Expect key mode to be several orders of magnitude faster than mnemonic mode.

## OpenPGP keys: `vanity-generator gpg`

### How it works

An OpenPGP v4 fingerprint is the SHA-1 of the public key packet, and that packet contains the key creation time. For an Ed25519 key the hashed data is exactly 54 bytes, which is a single SHA-1 block, and only the 4-byte creation time changes between candidates.

1. The CPU generates fresh random Ed25519 keys.
2. For every public key the GPU hashes every creation time between `--from` and `--to` and compares the fingerprint with your pattern.
3. The CPU verifies the fingerprint before writing an armored private key that GnuPG can import. Each key is exported once, even when multiple creation times match.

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
| `--device <n>` | GPU index, default 0. See [GPU selection](#gpu-selection) |
| `--opencl` | Select OpenCL explicitly |
| `--force` | Allow `--opencl` when CUDA is available or missing on NVIDIA |
| `--threads <n>` | CPU threads for key generation, default all |
| `--output <file>` | append armored private keys to this file (created readable by your user only) |
| `--hide-secret` | do not print private keys to the console, needs `--output` |

Times are Unix seconds, `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS`, all in UTC. The display options of the dashboard are listed above. Press `Ctrl+C` or `q` to stop.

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

Every additional fixed digit multiplies the expected work by 16, so the expected number of fingerprints per match is `16^n` for `n` fixed digits. The dashboard shows the measured rate and the expected time per match. The search is not limited by the creation time window, because new random keys are generated continuously. Keep the window at least a few weeks wide: with a very short window the CPU cannot generate keys fast enough to keep the GPU busy.

## TRON addresses: `vanity-generator tron`

A TRON address is derived like an Ethereum address, prefixed with the byte `0x41` and written in Base58Check: always 34 characters, always starting with `T`. The command has the same two modes (`key` and `mnemonic`, derivation path `m/44'/195'/0'/0/0`), the same safety measures and almost the same options as `eth`, with `--ignore-case` instead of `--case-sensitive`.

```
vanity-generator tron --suffix 8888 --output vanity.secret --hide-secret
vanity-generator tron --prefix TRX --suffix 66 --output vanity.secret --hide-secret
```

Use `vanity-generator verify tron vanity.secret` to check the saved file. See [TRON.md](TRON.md) for the patterns, options, difficulty and independent verification.

## Solana addresses (`vanity-generator sol`)

Use `sol` or `solana` to generate a random Ed25519 keypair or search for a case-sensitive Base58 pattern. Both CUDA and OpenCL support Solana. Use `--mode mnemonic` to generate a 12- or 24-word English recovery phrase at `m/44'/501'/0'/0'`. The CPU verifies matches before saving them.

```powershell
vanity-generator sol --keypair wallet.keypair.json --hide-secret
vanity-generator solana "A*88" --count 3 --output sol.secret --hide-secret
vanity-generator sol --mode mnemonic --words 24 --ask-passphrase --suffix 7 --output phrase.secret --hide-secret
vanity-generator verify sol phrase.secret --ask-passphrase
```

In mnemonic mode, `--output` saves the phrase, derivation path, address and Base58 private key. The optional `--keypair` JSON contains only the keypair. Both files are unencrypted. Keep the passphrase separately. See [SOLANA.md](SOLANA.md) for patterns, output formats and verification.

## TON wallets (`vanity-generator ton`)

Use `ton` for a workchain 0 wallet. The default is V5R1 on mainnet with a non-bounceable `UQ` address. Choose `--wallet v4r2` for V4R2, `--bounceable` for `EQ`, or `--testnet` for a testnet wallet. Patterns match the full 48-character Base64url address, including the tag and checksum.

```powershell
vanity-generator ton "UQA*88" --count 3 --output ton.secret --hide-secret
vanity-generator ton --wallet v4r2 --bounceable --prefix EQC --keypair ton.keypair.json --hide-secret
vanity-generator ton --mode mnemonic --output recovery.secret --hide-secret
vanity-generator verify ton recovery.secret
```

Key mode uses a random Ed25519 seed. Mnemonic mode defaults to a 24-word native TON phrase. Use `--words 12` for BIP39 or `--mnemonic-type bip39 --words 24` for 24-word BIP39. Both BIP39 lengths use `m/44'/607'/0'`. Keep the wallet version, network, derivation scheme and any password for recovery. Both export formats contain unencrypted signing keys. See [TON.md](TON.md) for patterns, passwords and verification.

## Tor onion addresses: `vanity-generator onion`

A Tor v3 onion address is the base32 encoding of an Ed25519 public key, a checksum and the version byte: always 56 characters followed by `.onion`, and always ending in `ad`, `id`, `qd` or `yd`. The command walks along the Ed25519 curve on the GPU, checks every candidate against your pattern, and saves each match as a Tor `HiddenServiceDir` (`hs_ed25519_secret_key`, `hs_ed25519_public_key`, `hostname`) that you copy to your Tor service. No secret is printed to the console.

```
vanity-generator onion --prefix hello
vanity-generator onion "tor*" --output keys --count 5
vanity-generator onion --prefix my --suffix aad
```

Every additional fixed character makes the search 32 times longer. See [ONION.md](ONION.md) for the patterns, options, output files, how to use them with Tor, difficulty and verification (`tools/verify_onion.py`).

## Security

See [SECURITY.md](SECURITY.md) for the full model. In short:

- Every secret comes straight from the operating system CSPRNG (`BCryptGenRandom` on Windows, `getrandom` on Linux). There is no pseudo random generator, no small seed and no user supplied seed, which avoids the weak-seed flaw that made the Profanity vanity address generator exploitable.
- Ethereum key mode starts every GPU search lane from its own fresh 256-bit random key, retires a lane as soon as it finds a match, and only ever shows the GPU public points. Mnemonic mode draws fresh entropy for every single candidate. The `onion` search works the same way: every lane starts from its own random Ed25519 scalar, and every saved key gets a fresh signing nonce prefix.
- The program makes no network requests and links no networking library. The dashboard reads GPU sensors through NVML and, for the voltage, runs `nvidia-smi` from the driver directory; neither ever sees key material, and the panel never draws it.
- Secret material lives in locked, wipe-on-free memory, is overwritten after use (including copies in temporary strings, the stack and the GPU buffers) and is never written through the C runtime's buffered streams. Crash reporting and core dumps are switched off for the process (best effort). Ed25519 point selection scans every entry in the relevant table row.
- Every GPU hit is verified on the CPU, and the `eth` generator runs known-answer self-tests (including public test vectors such as the `abandon ... about` recovery phrase) on the CPU and the GPU at start-up. The `tron`, `sol`, `ton` and `onion` generators do the same with their own vectors.
- This project has not been independently audited. Generate important keys on a trusted, offline machine and verify them with `tools/verify_eth.py`, `tools/verify_tron.py`, `tools/verify_solana.py`, `tools/verify_ton.py`, `tools/verify_onion.py` or another independent tool.

## Troubleshooting

- `no OpenCL GPU found` or `no OpenCL platform found` means the system loader could not find a GPU driver. Install the vendor driver and check the OpenCL device index.
- `CUDA <version>.props was not found`: install the Visual Studio Integration component of the CUDA Toolkit, or pass `/p:CudaVersion=<installed version>`.
- `nvcc fatal : Host compiler targets unsupported OS` or other host compiler errors: install the "MSVC v143 build tools" component and set `PlatformToolset` to `v143`.
- If a CUDA kernel is unavailable for your card, install the vendor OpenCL driver for automatic fallback or add the architecture to `CMAKE_CUDA_ARCHITECTURES` (Linux) or `CodeGeneration` (Windows) and rebuild.
- `GPU self-test failed`: the GPU produced a wrong result for a known test. Do not use the program on this machine until the cause is found (overclocking, an unstable GPU or a broken driver are the usual suspects).
- If the dashboard shows `no telemetry`, run `vanity-generator monitor` to check NVML (`libnvidia-ml.so.1` on Linux or `nvml.dll` on Windows). The generators work without it.
- `VOLTAGE n/a`: your driver does not report a core voltage through `nvidia-smi -q -d VOLTAGE`. Run that command yourself; if it prints `N/A` too, there is nothing the program can read.
- `warning: secret memory could not be locked in RAM`: the operating system refused to pin the secret buffers (on Linux the `memlock` limit is too low, on Windows the working-set quota could not be raised). The search still works and every secret is still wiped, but the system may page it out; see [SECURITY.md](SECURITY.md).
- `onion`: `cannot create the directory`: the parent folder of `--output` does not exist or is not writable. The folder itself is created automatically.
- The panel looks broken in an old console: use Windows Terminal, or add `--ascii`, or use `--ui plain`.

## License

Apache License 2.0, see [LICENSE.txt](LICENSE.txt).

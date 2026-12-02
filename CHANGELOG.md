# Changelog

All notable changes to this project are listed here. The project follows [Semantic Versioning](https://semver.org/).
`vanity-generator --version` prints the version of the binary.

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

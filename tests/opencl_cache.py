import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def check(exe, device, folder):
    cache = folder / "kernels"
    build = "OpenCL: building the search kernel"
    hit = "OpenCL: loaded cached kernel"
    saved = "OpenCL: saved compiled kernel"

    def run(command, output="result.secret"):
        target = ["--output", "keys"] if command[0] == "onion" else ["--output", output, "--hide-secret"]
        result = subprocess.run([exe, *command, *target, "--opencl", "--force", "--device", str(device),
                                 "--duration", "10s", "--ui", "plain", "--voltage", "off"],
                                cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", timeout=240)
        require(result.returncode == 0 and "self-test    : passed" in result.stdout, f"{command} failed")
        require("(OpenCL," in result.stdout and "1 match(es)" in result.stderr, f"{command} did not finish on OpenCL")
        require((build in result.stderr) != (hit in result.stderr), f"{command} has ambiguous cache diagnostics")
        return result.stderr

    def entries():
        return {p: (p.stat().st_mtime_ns, p.stat().st_size) for p in cache.glob("*.bin")}

    commands = [["eth", "a"], ["tron", "--suffix", "8"], ["sol"], ["ton"], ["onion", "--prefix", "aa"],
                ["gpg", "--prefix", "A"]]
    commands.extend([*cmd, "--mode", "mnemonic", "--words", "12"] for cmd in commands[:4])
    binaries = []
    for cmd in commands:
        before = entries()
        require(saved in run(cmd), f"{cmd} did not save a kernel")
        after = entries()
        new = after.keys() - before.keys()
        require(len(new) == 1 and before.items() <= after.items(), f"{cmd} overwrote another kernel")
        binary = new.pop()
        require(binary.stat().st_size > 0, "Empty kernel")
        binaries.append(binary)
        require(hit in run(cmd) and entries() == after, f"{cmd} did not reuse its kernel")
        print(f"{' '.join(cmd)} cache passed", flush=True)

    first = binaries[0]
    original = first.read_bytes()
    require(hit in run(["ethereum", "b"]), "Changing the pattern lost the cached kernel")
    require(first.read_bytes() == original, "Cache hit rewrote the kernel")
    changed = bytearray(original)
    changed[len(changed) // 2] ^= 1
    for bad in (b"", original[:64], binaries[1].read_bytes(), changed, original + b"extra", original[:-4] + b"\xff" * 4):
        first.write_bytes(bad)
        require(saved in run(commands[0]) and first.read_bytes() != bad, "Damaged or mismatched kernel was used")
        require(hit in run(commands[0]), "Rebuilt kernel was not reusable")

    alias = folder / "linked.bin"
    alias.hardlink_to(first)
    snapshot = alias.read_bytes()
    require(build in run(commands[0]) and first.samefile(alias) and alias.read_bytes() == snapshot, "Modified hard link")
    alias.unlink()
    first.unlink()
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda index: run(commands[0], f"{index}.secret"), range(2)))
    require(hit in run(commands[0]) and set(cache.iterdir()) == set(binaries), "Concurrent cache write failed")

    cache.rename(folder / "old")
    cache.write_bytes(b"keep")
    require(build in run(commands[0]) and cache.read_bytes() == b"keep", "Unavailable cache prevented startup")
    print("Cache isolation, recovery, concurrent writes and fallback passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", type=Path, default=Path(__file__).resolve().parents[1] / "x64/Release/vanity-generator.exe")
    parser.add_argument("--device", type=int, default=0)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(args.executable.resolve(strict=True), args.device, Path(directory))

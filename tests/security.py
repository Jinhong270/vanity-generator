import argparse
import base64
import os
from pathlib import Path
import re
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def check(exe, folder, flags):
    def run(command, status=0):
        result = subprocess.run([exe, *command, *flags, "--ui", "plain", "--voltage", "off", "--duration", "8s"],
                                cwd=folder, input="", capture_output=True, encoding="utf-8", timeout=120)
        text = result.stdout + result.stderr
        for secret in ("private key :", "mnemonic    :", "BEGIN PGP PRIVATE KEY", "test-passphrase"):
            require(secret not in text, f"{command[0]} leaked a secret")
        require(result.returncode == status, f"{command[0]} returned {result.returncode}, expected {status}")
        if status:
            require("=== match" not in text and "error:" in text, f"{command[0]} reported an unsaved match")
        return text

    targets = [["eth", "a"], ["tron", "--suffix", "8"], ["gpg", "--prefix", "A"], ["sol"], ["ton"]]
    for command in targets:
        run([*command, "--output", "a", "--log", "./a"], 1 if command[0] in ("sol", "ton") else 2)
        run([*command, "--output", "--hide-secret"], 2)
        run([*command, "--passphrase=test-passphrase"], 2)
    run(["eth", "a", "--mode", "mnemonic", "--passphrase", "--hide-secret"], 2)
    run(["tron", "--suffix", "8", "--output", "a", "--output", "b"], 2)
    run(["gpg", "--prefix", "A", "--uid", "bad\nuid"], 2)
    run(["onion", "--prefix", "ab", "--output", "keys", "--log", "./keys"], 2)
    run(["monitor", "--log", "a", "--log", "b"], 2)
    require(not list(folder.iterdir()), "Rejected arguments created files")

    path = folder / "output.secret"
    run(["eth", "a", "--output", path.name, "--hide-secret"])
    original = path.read_bytes()
    require(b"private key :" in original, "Missing private export")
    alias = folder / "alias"
    os.link(path, alias)
    for command in targets + [
        ["eth", "a", "--mode", "mnemonic", "--no-gpu-sweep"],
        ["tron", "--suffix", "8", "--mode", "mnemonic", "--no-gpu-sweep"],
    ]:
        text = run([*command, "--count", "2", "--output", path.name, "--hide-secret"], 1)
        require("self-test    : passed" in text and "0 match(es)" in text, "Save failure counted as a match")
        require(path.read_bytes() == original, "Changed a linked output file")
    run(["eth", "a", "--output", path.name, "--log", alias.name], 2)
    alias.unlink()
    run(["eth", "a", "--output", path.name, "--hide-secret"])
    require(path.read_bytes().startswith(original) and path.stat().st_size > len(original), "Append failed")

    keys = folder / "keys"
    keys.mkdir(mode=0o700)
    marker = keys / ".write-test"
    marker.write_bytes(b"keep")
    run(["onion", "--prefix", "ab", "--output", keys.name])
    require(marker.read_bytes() == b"keep" and not list(keys.glob(".write-test-*")), "Unsafe directory probe")
    require(len(list(keys.glob("*.onion/hs_ed25519_secret_key"))) == 1, "Missing onion key")

    pgp = folder / "keys.asc"
    run(["gpg", "--prefix", "A", "--count", "5", "--hide-secret", "--output", pgp.name])
    blocks = re.findall(r"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n(.*?)\n=", pgp.read_text(), re.S)
    packets = [base64.b64decode(block) for block in blocks]
    require(len(packets) == 5 and all(p[0] == 0xC5 and p[1] < 192 and p[20] == 0x40 for p in packets),
            "Expected five Ed25519 packets")
    require(len({p[21:53] for p in packets}) == 5, "OpenPGP batch reused a public key")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", type=Path, default=Path(__file__).resolve().parents[1] / "x64/Release/vanity-generator.exe")
    parser.add_argument("--backend", choices=["cuda", "opencl"], default="cuda")
    parser.add_argument("--device", type=int, default=0)
    args = parser.parse_args()
    flags = ["--device", str(args.device)]
    if args.backend == "opencl":
        flags.extend(["--opencl", "--force"])
    with tempfile.TemporaryDirectory() as directory:
        check(args.executable.resolve(strict=True), Path(directory), flags)
    print(f"Security checks passed on {args.backend}.")

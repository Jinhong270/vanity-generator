import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import verify_eth
import verify_onion
import verify_tron


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(args, command, directory, expected=0):
    result = subprocess.run(
        [args.executable, *command, "--device", str(args.device), "--ui", "plain", "--voltage", "off", "--duration", "8s"],
        cwd=directory, capture_output=True, encoding="utf-8", errors="replace", timeout=240, stdin=subprocess.DEVNULL,
    )
    failures = [line for line in result.stderr.splitlines() if line.startswith(("error:", "warning: discarded"))]
    require(result.returncode == expected, f"{command[0]} exited with {result.returncode}. {failures}")
    if expected:
        return result.stderr
    require(not failures, f"{command[0]} failed. {failures}")
    expected_device = "CUDA" if args.backend == "cuda" else "OpenCL"
    require(re.search(r"^device +: .* \(" + expected_device + ",", result.stdout, re.M), "Wrong GPU backend")
    require("self-test    : passed" in result.stdout, "Missing GPU self-test")
    require("private key :" not in result.stdout and "mnemonic    :" not in result.stdout, "Secret printed")
    if args.backend == "fallback":
        require("Falling back to OpenCL" in result.stderr, "Missing automatic fallback message")
    return result.stdout


def field(text, name):
    match = re.search("^" + re.escape(name) + r" +: (.+)$", text, re.M)
    require(match, f"Missing {name}")
    return match.group(1)


def check_wallet(command, mnemonic, output, folder):
    eth = command in ("eth", "ethereum")
    verifier = verify_eth if eth else verify_tron
    text = (folder / "result.secret").read_text()
    address = field(output, "address")
    require(field(text, "address") == address, "Incorrect saved address")
    key = verify_eth.parse_private_key(field(text, "private key"))
    require(key is not None, "Invalid generated key")
    if mnemonic:
        phrase = field(text, "mnemonic")
        require(len(phrase.split()) == (24 if eth else 12), "Incorrect word count")
        require(verify_eth.check_mnemonic(phrase) is None, "Invalid phrase")
        require(verifier.derive_key(phrase, "test-only") == key, "Wrong derivation")
    derived = verifier.address_of(key)
    if eth:
        derived = verify_eth.checksum_address(derived)
    require(derived == address, "Address mismatch")


def check_onion(address, folder):
    path = folder / "keys" / address
    secret = verify_onion.read_key_file(str(path / "hs_ed25519_secret_key"), verify_onion.SECRET_HEADER, 64)
    public = verify_onion.read_key_file(str(path / "hs_ed25519_public_key"), verify_onion.PUBLIC_HEADER, 32)
    scalar = int.from_bytes(secret[:32], "little")
    require(scalar % 8 == 0 and 2**254 <= scalar < 2**255, "Invalid onion scalar")
    point = verify_onion.point_mul(scalar, verify_onion.base_point())
    require(verify_onion.encode(point) == public, "Onion public key mismatch")
    require(verify_onion.onion_address(public) + ".onion" == address, "Onion address mismatch")
    require((path / "hostname").read_text().strip() == address, "Hostname mismatch")


def check_gpg(fingerprint, folder):
    gpg = shutil.which("gpg") or shutil.which("gpg", path=os.path.join(os.environ.get("ProgramFiles", ""), "Git", "usr", "bin"))
    if not gpg:
        print("GnuPG unavailable. Skipping external fingerprint check.")
        return
    home = folder / "gnupg"
    home.mkdir(mode=0o700)
    result = subprocess.run([gpg, "--homedir", home.name, "--batch", "--no-autostart", "--with-colons", "--show-keys",
                             "result.secret"], cwd=folder, capture_output=True, timeout=30)
    require(result.returncode == 0 and b"fpr:::::::::" + fingerprint.encode() + b":" in result.stdout,
            "GnuPG fingerprint mismatch")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", type=Path, default=ROOT / "x64" / "Release" / "vanity-generator.exe")
    parser.add_argument("--backend", choices=["cuda", "opencl", "fallback"], required=True)
    parser.add_argument("--device", type=int, default=0)
    args = parser.parse_args()
    args.executable = args.executable.resolve(strict=True)
    flags = ["--opencl", "--force"] if args.backend == "opencl" else []
    cases = [
        (["gpg", "--prefix", "AB", "--from", "1700000000", "--to", "1700001024"], r"AB[0-9A-F]{38}"),
        (["ethereum", "0xAbC", "--case-sensitive"], r"0xAbC[0-9a-fA-F]{37}"),
        (["tron", "--prefix", "TA", "--suffix", "1"], r"TA.{31}1"),
        (["tor", "--prefix", "ab", "--suffix", "ad"], r"ab[a-z2-7]{52}ad\.onion"),
        (["eth", "--mode", "mnemonic", "--words", "24", "0x8"], r"0x8[0-9a-fA-F]{39}"),
        (["tron", "--mode", "mnemonic", "--words", "12", "--suffix", "8"], r"T.{32}8"),
    ]
    for command, pattern in cases:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            name = command[0]
            mnemonic = "mnemonic" in command
            if args.backend == "cuda":
                error = run(args, command + ["--opencl"], folder, 1)
                require("CUDA is available" in error and "--opencl --force" in error, "Missing CUDA guard")
            error = run(args, command + ["--force"], folder, 2)
            require("--force requires --opencl" in error, "Missing --force guard")
            require(not list(folder.iterdir()), "Rejected arguments created output files")
            if mnemonic:
                command.extend(["--passphrase", "test-only", "--no-gpu-sweep"])
            if name == "tor":
                command.extend(["--output", "keys"])
            else:
                command.extend(["--output", "result.secret", "--hide-secret"])
            output = run(args, command + flags, folder)
            value = field(output, "fingerprint" if name == "gpg" else "address")
            require(re.fullmatch(pattern, value), f"Incorrect {name} pattern")
            if name == "gpg":
                check_gpg(value, folder)
            elif name == "tor":
                check_onion(value, folder)
            else:
                check_wallet(name, mnemonic, output, folder)
        print(f"{args.backend} {name}{' mnemonic' if mnemonic else ''} passed", flush=True)


if __name__ == "__main__":
    main()

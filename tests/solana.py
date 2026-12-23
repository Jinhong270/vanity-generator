import argparse
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import verify_solana


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(exe, directory, command, expected=0, answers=""):
    result = subprocess.run([exe, *command, "--ui", "plain", "--voltage", "off", "--duration", "10s"],
                            cwd=directory, input=answers, capture_output=True, encoding="utf-8", timeout=120)
    for secret in ("private key :", "mnemonic    :", "sample-passphrase"):
        require(secret not in result.stdout + result.stderr, "Unexpected console secret")
    require(result.returncode == expected, f"{command} exited with {result.returncode}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", type=Path, default=ROOT / "x64" / "Release" / "vanity-generator.exe")
    parser.add_argument("--backend", choices=["cuda", "opencl", "fallback"], required=True)
    parser.add_argument("--device", type=int, default=0)
    args = parser.parse_args()
    exe = args.executable.resolve(strict=True)
    flags = ["--device", str(args.device), "--hide-secret", "--no-gpu-sweep"]
    if args.backend == "opencl":
        flags.extend(["--opencl", "--force"])
    backend = "CUDA" if args.backend == "cuda" else "OpenCL"
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        help_text = run(exe, folder, ["sol", "--help"])
        require("vanity-generator sol " in help_text and run(exe, folder, ["help", "solana"]) == help_text,
                "Inconsistent help")
        for invalid in [
            ["--prefix", "0"], ["--suffix", "l"], ["--middle", "I"], ["--prefix", "A*"],
            ["x" * 45], ["z" * 44], ["A*C*D"], ["A", "--suffix", "8"], ["--middle-at", "2"],
            ["--middle", "BB", "--middle-at", "43"], ["--prefix", "ab", "--middle", "c", "--middle-at", "1"],
            ["--mode", "invalid"], ["--words", "12"], ["--ask-passphrase"], ["--passphrase", "unused"],
            ["--mode", "mnemonic", "--words", "15"], ["--mode", "mnemonic", "--passphrase", "x" * 256],
            ["--mode", "mnemonic", "--passphrase", "a", "--ask-passphrase"],
            ["--mode", "mnemonic", "--keypair", "a", "--hide-secret"],
            ["--mode", "mnemonic", "--keypair", "a", "--output", "a"],
            ["--hide-secret"], ["--keypair", "a", "--output", "b"],
            ["--count", "2", "--keypair", "a"], ["--force"],
        ]:
            run(exe, folder, ["sol", *invalid], 2)
        run(exe, folder, ["sol", "--keypair", "wallet.json", "--log", "./wallet.json"], 1)
        run(exe, folder, ["sol", "--mode", "mnemonic", "--ask-passphrase"], 2, "first\nsecond\n")
        run(exe, folder, ["sol", "--mode", "mnemonic", "--keypair", "a", "--output", "./a"], 1)
        run(exe, folder, ["sol", "--mode", "mnemonic", "--keypair", "a", "--output", "b", "--log", "./b"], 1)
        require(not list(folder.iterdir()), "Rejected command created files")
        wallet = folder / "wallet.json"
        output = run(exe, folder, ["solana", "--keypair", wallet.name, *flags])
        require(f"({backend}," in output and "self-test    : passed" in output, "Missing backend or self-test")
        original = wallet.read_bytes()
        [(pair, saved)] = verify_solana.read_keypairs(original.decode().strip())
        address = verify_solana.verify(pair, saved)
        require("address     : " + address in output, "Keypair JSON does not match the console")
        run(exe, folder, ["sol", "--keypair", wallet.name, *flags], 1)
        require(original == wallet.read_bytes(), "Existing keypair was modified")

        blocked = folder / "read-only.secret"
        blocked.write_bytes(b"unchanged")
        blocked.chmod(stat.S_IREAD)
        try:
            result = run(exe, folder, ["sol", "--output", blocked.name, *flags], 1)
            require("=== match" not in result and blocked.read_bytes() == b"unchanged", "Reported an unsaved result")
        finally:
            blocked.chmod(stat.S_IWRITE)

        path = folder / "result.secret"
        expected = []
        for command, check in [
            (["A*8"], lambda a: a.startswith("A") and a.endswith("8")),
            (["--prefix", "1"], lambda a: a.startswith("1")),
            (["--pattern", "z"], lambda a: a.startswith("z") and len(a) == 43),
            (["--middle", "k", "--ignore-case"], lambda a: a[(len(a) - 1) // 2].lower() == "k"),
            (["--middle", "B", "--middle-at", "43"], lambda a: len(a) == 44 and a.endswith("B")),
            (["A" + "*" * 40 + "F**"], lambda a: len(a) == 44 and a[0] == "A" and a[-3] == "F"),
        ]:
            output = run(exe, folder, ["sol", *command, "--output", path.name, "--count", "3", *flags])
            addresses = re.findall(r"^address +: (\S+)$", output, re.M)
            require(len(addresses) == 3 and all(map(check, addresses)), f"Incorrect matches for {command}")
            expected.extend(addresses)
        actual = [verify_solana.verify(*item) for item in verify_solana.read_keypairs(path.read_text().strip())]
        require(actual == expected and len(set(actual)) == len(actual), "Invalid batch output")

        for size, extra, pw, answers in [
            (12, [], "", ""),
            (24, ["--words", "24", "--ask-passphrase"], "sample-passphrase", "sample-passphrase\n" * 2),
            (12, ["--words", "12", "--passphrase", "sample-passphrase"], "sample-passphrase", ""),
        ]:
            secret = folder / f"{size}-{len(pw)}.secret"
            keyfile = secret.with_suffix(".json")
            output = run(exe, folder, ["solana", "--mode", "mnemonic", *extra, "--suffix", "7", "--output",
                                      secret.name, "--keypair", keyfile.name, *flags], answers=answers)
            text = secret.read_text().strip()
            require("sample-passphrase" not in text, "Stored passphrase")
            phrase = re.search(r"^mnemonic +: (.+)$", text, re.M)
            require(phrase and len(phrase[1].split()) == size, "Incorrect recovery phrase length")
            [(pair, saved)] = verify_solana.read_keypairs(text, pw)
            [(json_pair, _)] = verify_solana.read_keypairs(keyfile.read_text().strip())
            require(pair == json_pair, "Different text and JSON keys")
            address = verify_solana.verify(pair, saved)
            require(address.endswith("7") and "address     : " + address in output, "Incorrect mnemonic address")
            if pw:
                for wrong in (None, "incorrect"):
                    try:
                        list(verify_solana.read_keypairs(text, wrong))
                    except SystemExit:
                        continue
                    raise RuntimeError("Accepted a missing or wrong passphrase")

        batch = folder / "batch.secret"
        output = run(exe, folder, ["sol", "--mode", "mnemonic", "--count", "3", "--output", batch.name, *flags])
        addresses = [verify_solana.verify(*item) for item in verify_solana.read_keypairs(batch.read_text().strip())]
        require(len(set(addresses)) == 3 and addresses == re.findall(r"^address +: (\S+)$", output, re.M),
                "Invalid mnemonic batch")
    print(f"Solana {backend} tests passed.")


if __name__ == "__main__":
    main()

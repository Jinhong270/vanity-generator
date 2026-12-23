import argparse
import csv
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import verify_ton as ton

PASSWORD = "test-passphrase-123"
KNOWN = "UQCUp64SJJ505dIdcgHDG1oD8JKMLXpQzu5W6lLFdQGtA8kY"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def reject(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise RuntimeError("Verifier accepted invalid input")


def vectors():
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    for wallet, network, bounce, expected in [
        ("v5r1", "mainnet", False, KNOWN),
        ("v5r1", "testnet", True, "kQBlzTcyZhQiECg0bU2xZyOorM5qAU6Kwxu9X76R2XsOnT60"),
        ("v4r2", "mainnet", True, "EQDNrJfJFisuFBrURjgosqcO_fh2K5foNWPzUr7PkC6Ipopv"),
        ("v4r2", "testnet", False, "0QDNrJfJFisuFBrURjgosqcO_fh2K5foNWPzUr7PkC6Ipmwg"),
    ]:
        require(ton.addresses(public, wallet, network, bounce)[0] == expected, "Wallet contract vector")
    for scheme, phrase, password, expected in [
        (ton.NATIVE, "abandon " * 23 + "clean", "", "UQCWOnDcjAzqnIC6RWKtxwB3-2_sno2Su1oAWlhihDQQ5PcK"),
        (ton.NATIVE, "abandon " * 22 + "anger unfold", "test-only", "UQB5viND6rc1bAnczA_O4IkhybOc3TldmYBXsi_ITqGQtAeh"),
        (ton.BIP39, "abandon " * 11 + "about", "", "UQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLtaT"),
        (ton.BIP39, "abandon " * 23 + "art", "test-only", "UQBKdtcpFpxSBjD2UOz3BDKFQdofbumFVRV15p2ZRRBPjd68"),
    ]:
        seed = ton.derive_seed(phrase, scheme, password)
        require(ton.addresses(ton.public_key(seed), "v5r1", "mainnet", False)[0] == expected, "Mnemonic vector")
    reject(ton.derive_seed, "abandon " * 23 + "clean", ton.NATIVE, PASSWORD)
    reject(ton.derive_seed, "abandon " * 11 + "about", ton.NATIVE, "")
    reject(ton.derive_seed, "abandon " * 11 + "abandon", ton.BIP39, "")
    reject(ton.derive_seed, "neveraword " * 23 + "clean", ton.NATIVE, "")
    for malformed in ["", "{}", '{"wallet":"v5r1","wallet":"v4r2"}', "=== match 1 ===\naddress : " + KNOWN,
                      "=== match 1 ===\nnetwork : testnet\nnetwork : mainnet", '{"secretKey":123}']:
        reject(lambda: list(ton.read_records(malformed)))


def run(exe, folder, command, expected=0, answers="", duration="15s"):
    runtime = [] if command[0] == "help" else ["--ui", "plain", "--voltage", "off", "--duration", duration]
    result = subprocess.run([exe, *command, *runtime], cwd=folder, input=answers, capture_output=True,
                            encoding="utf-8", timeout=180)
    log = result.stdout + result.stderr
    require(not any(x in log for x in ("private key :", "mnemonic    :", PASSWORD)), "Secret printed")
    require(result.returncode == expected, f"{command[:2]} returned {result.returncode} instead of {expected}")
    return result


def check_cli(exe, folder):
    help_text = run(exe, folder, ["ton", "--help"]).stdout
    require("vanity-generator ton " in help_text and run(exe, folder, ["help", "ton"]).stdout == help_text,
            "Inconsistent TON help")
    require("  ton " in run(exe, folder, ["help"]).stdout, "Missing command")
    for invalid in [
        ["EQ"], ["UQ", "--bounceable"], ["UQ", "--testnet"], ["UQE"], ["UQ0"], ["uqA"],
        ["--prefix", "UQ*"], ["--suffix", "+"], ["--middle", "/"], ["--prefix", "UQ", "--suffix", "="],
        ["UQ" + "A" * 47], ["UQ*A*B"], [KNOWN[:-1] + "Z"], ["--pattern", "UQ", "--middle", "B"],
        ["--middle-at", "0"], ["--middle", "x", "--middle-at", "48"], ["--middle", "xx", "--middle-at", "47"],
        ["--prefix", "UQA", "--middle", "B", "--middle-at", "2"], ["--suffix=", "--count", "1"],
        ["--mode", "wrong"], ["--words", "24"], ["--passphrase", PASSWORD], ["--ask-passphrase"],
        ["--mode", "mnemonic", "--words", "18"], ["--mode", "mnemonic", "--passphrase", "x" * 256],
        ["--mode", "mnemonic", "--passphrase", PASSWORD, "--ask-passphrase"],
        ["--mode", "mnemonic", "--mnemonic-type", "ton", "--words", "12"], ["--mnemonic-type", "ton"],
        ["--mode", "mnemonic", "--mnemonic-type", "unknown"], ["--wallet", "v5beta"], ["--wallet"],
        ["--wallet", "v4r2", "--wallet", "v5r1"], ["--mode", "mnemonic", "--keypair", "k", "--hide-secret"],
        ["--mode", "mnemonic", "--keypair", "k", "--output", "k"], ["--hide-secret"], ["--count", "0"],
        ["--threads", "0"], ["--threads", "257"], ["--threads", "four"],
        ["--output", "wallet.secret", "--log", "--hide-secret"], ["--log", "-h"], ["--log", ""],
        ["--keypair", "k", "--output", "b"], ["--count", "2", "--keypair", "k"], ["--force"],
    ]:
        run(exe, folder, ["ton", *invalid], 2)
    run(exe, folder, ["ton", "--mode", "mnemonic", "--ask-passphrase"], 2, "one\ntwo\n")
    for invalid in [
        ["--output", "a", "--log", "./a"], ["--keypair", "k", "--log", "./k"],
        ["--mode", "mnemonic", "--output", "a", "--keypair", "./a"], ["--output", "no-such-dir/a"],
    ]:
        run(exe, folder, ["ton", *invalid], 1)
    if sys.platform == "win32":
        for invalid in [
            ["--output", "a", "--log", "A"], ["--output", "a", "--log", "a::$DATA"],
            ["--output", "a."], ["--output", "a "], ["--keypair", "aux.json"], ["--output", "NUL.secret"],
            ["--output", "CON.txt"], ["--output", "com1.secret"], ["--log", "LPT1.csv"],
        ]:
            run(exe, folder, ["ton", *invalid], 1)
    require(not list(folder.iterdir()), "Rejected commands created files")


def check_key(exe, folder, flags, backend):
    keyfile = folder / "one.keypair.json"
    command = ["ton", "--keypair", keyfile.name, *flags]
    result = run(exe, folder, command)
    require(f"({backend}," in result.stdout and "self-test    : passed" in result.stdout, "Backend or startup test")
    [address] = ton.verify_file(keyfile)
    require(address.startswith("UQ") and "address     : " + address in result.stdout, "Wrong default address")
    original = keyfile.read_bytes()
    data = json.loads(original)
    require(data["wallet"] == "v5r1" and data["network"] == "mainnet", "Wrong wallet defaults")
    run(exe, folder, command, 1)
    require(keyfile.read_bytes() == original, "Existing JSON was modified")
    for field in data:
        value = data[field]
        reject(ton.verify, {**data, field: value[:-1] + ("0" if value[-1] != "0" else "1")})
    reject(ton.verify, {**data, "wallet": "v4r2"})
    reject(ton.verify, {**data, "network": "testnet"})

    blocked = folder / "read-only.secret"
    blocked.write_bytes(b"unchanged")
    blocked.chmod(stat.S_IREAD)
    try:
        failed = run(exe, folder, ["ton", "--output", blocked.name, *flags], 1)
        require("=== match" not in failed.stdout and blocked.read_bytes() == b"unchanged", "Reported unsaved wallet")
    finally:
        blocked.chmod(stat.S_IWRITE)
    output = folder / "wallets.secret"
    expected = []
    for options, check in [
        (["UQA*8"], lambda x: x.startswith("UQA") and x.endswith("8")),
        (["--prefix", "eqb", "--bounceable", "--ignore-case", "--wallet", "v4r2"], lambda x: x.startswith("EQB")),
        (["--testnet", "--pattern", "0Q***_"], lambda x: x.startswith("0Q") and x.endswith("_")),
        (["--testnet", "--bounceable", "--wallet", "V4R2", "--suffix=--"], lambda x: x.startswith("kQ") and x.endswith("--")),
        (["--middle", "O", "--ignore-case"], lambda x: x[23].lower() == "o"),
        (["--prefix", "UQD", "--middle", "0", "--middle-at", "5", "--suffix", "l"],
         lambda x: x.startswith("UQD") and x[5] == "0" and x[-1] == "l"),
        (["--middle", "I", "--middle-at", "47"], lambda x: x.endswith("I")),
        (["UQ" + "*" * 6 + "B" + "*" * 39], lambda x: x.startswith("UQ") and x[8] == "B"),
    ]:
        result = run(exe, folder, ["ton", *options, "--count", "3", "--output", output.name, *flags])
        matches = re.findall(r"^address +: (\S+)$", result.stdout, re.M)
        require(len(matches) == 3 and all(map(check, matches)), f"Wrong pattern result for {options}")
        expected.extend(matches)
    require(len(set(expected)) == len(expected) and ton.verify_file(output) == expected, "Batch key verification")
    for threads in [1, 4]:
        path = folder / f"batch-{threads}.secret"
        result = run(exe, folder, ["ton", "--count", "23", "--threads", str(threads), "--output", path.name, *flags])
        addresses = ton.verify_file(path)
        require(len(set(addresses)) == 23 and addresses == re.findall(r"^address +: (\S+)$", result.stdout, re.M),
                "CPU verification changed the number or order of results")


def check_mnemonic(exe, folder, flags):
    for i, (extra, scheme, words, password) in enumerate([
        (["--suffix", "7"], ton.NATIVE, 24, ""),
        (["--words", "24", "--ask-passphrase", "--testnet", "--prefix", "0QA"], ton.NATIVE, 24, PASSWORD),
        (["--mnemonic-type", "ton", "--wallet", "v4r2", "--passphrase", "A" * 255], ton.NATIVE, 24, "A" * 255),
        (["--words", "12", "--passphrase", PASSWORD, "--bounceable", "--suffix", "_"], ton.BIP39, 12, PASSWORD),
        (["--mnemonic-type", "bip39", "--words", "24", "--ask-passphrase", "--wallet", "v4r2"], ton.BIP39, 24, PASSWORD),
    ]):
        file = folder / f"recovery-{i}.secret"
        json_file = file.with_suffix(".keypair.json")
        log = file.with_suffix(".csv")
        answers = (password + "\n") * 2 if "--ask-passphrase" in extra else ""
        command = ["ton", "--mode", "mnemonic", *extra, *flags, "--output", file.name, "--keypair", json_file.name,
                   "--log", log.name]
        result = run(exe, folder, command, answers=answers)
        text = file.read_text()
        [record] = ton.read_records(text)
        require(len(record["mnemonic"].split()) == words and record["derivation"] == scheme, "Wrong mnemonic scheme")
        [address] = ton.verify_file(file, password)
        require("address     : " + address in result.stdout, "Wrong console address")
        if "--suffix" in extra:
            require(address.endswith(extra[extra.index("--suffix") + 1]), "Wrong mnemonic suffix")
        if "--prefix" in extra:
            require(address.startswith(extra[extra.index("--prefix") + 1]), "Wrong mnemonic prefix")
        [pair] = ton.read_records(json_file.read_text())
        require(ton.verify(pair) == address and pair["secretKey"] == record["secretKey"], "Different JSON and text wallets")
        for secret in [record["secretKey"][:64], record["mnemonic"], password]:
            if secret:
                require(secret not in result.stdout + result.stderr + log.read_text(), "Secret in console or log")
        if password:
            require(password not in text + json_file.read_text(), "Password in export")
            reject(ton.verify_file, file)
            reject(ton.verify_file, file, "incorrect")
        reject(ton.verify, {**record, "mnemonic": "abandon " * 11 + "abandon"}, password)
        reject(ton.verify_file, json_file, "incorrect")
        for expect, code in [(address, 0), ("wrong", 1)]:
            checked = subprocess.run([sys.executable, "-B", ROOT / "tools" / "verify_ton.py", json_file, "--expect", expect],
                                     capture_output=True, text=True, timeout=20)
            require(checked.returncode == code, "Incorrect verifier --expect behavior")
    batch = folder / "batch.secret"
    result = run(exe, folder, ["ton", "--mode", "mnemonic", "--count", "3", "--threads", "2", *flags, "--output", batch.name])
    found = ton.verify_file(batch)
    require(len(set(found)) == 3 and found == re.findall(r"^address +: (\S+)$", result.stdout, re.M), "Mnemonic batch")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", type=Path, default=ROOT / "x64" / "Release" / "vanity-generator.exe")
    parser.add_argument("--backend", choices=["cuda", "opencl", "fallback", "offline"], required=True)
    parser.add_argument("--device", type=int, default=0)
    args = parser.parse_args()
    vectors()
    if args.backend == "offline":
        print("TON offline vectors passed.")
        return
    exe = args.executable.resolve(strict=True)
    flags = ["--device", str(args.device), "--hide-secret", "--no-gpu-sweep"]
    if args.backend == "opencl":
        flags.extend(["--opencl", "--force"])
    backend = "CUDA" if args.backend == "cuda" else "OpenCL"
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        check_cli(exe, folder)
        print("TON CLI tests passed.", flush=True)
        check_key(exe, folder, flags, backend)
        print(f"TON {backend} key tests passed.", flush=True)
        check_mnemonic(exe, folder, flags)
        print(f"TON {backend} mnemonic tests passed.", flush=True)
        log = folder / "telemetry.csv"
        output = folder / "timed.secret"
        result = run(exe, folder, ["ton", "--suffix", "000000000000", "--log", log.name, "--output", output.name, *flags],
                     duration="2s")
        require("0 match(es)" in result.stderr and not output.exists(), "Timed search")
        rows = list(csv.reader(log.read_text().splitlines()))
        require(len(rows) > 1 and rows[0][0] == "time_s", "Missing telemetry samples")
        for row in rows[1:]:
            require(len(row) == len(rows[0]) and all(not entry or isinstance(float(entry), float) for entry in row),
                    "Invalid telemetry")
        stopped = run(exe, folder, ["ton", "--mode", "mnemonic", "--suffix", "000000000000", "--output", output.name,
                                    *flags], duration="1s")
        elapsed = re.search(r"0 match\(es\) in ([0-9.]+) s", stopped.stderr)
        require(elapsed and float(elapsed[1]) <= 2.5 and not output.exists(), "Timed mnemonic search")
    print(f"TON {backend} tests passed.")


if __name__ == "__main__":
    main()

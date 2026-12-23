import argparse
import getpass
import hashlib
import hmac
import json
import re
import sys
import unicodedata
import warnings

from verify_eth import check_mnemonic
from verify_onion import base_point, encode, point_mul

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SOLANA_PATH = (44, 501, 0, 0)
PATH_TEXT = "m" + "".join(f"/{index}'" for index in SOLANA_PATH)
PASSPHRASE_LINE = "passphrase  : required, not stored in this file"


def base58(data):
    value = int.from_bytes(data, "big")
    text = ""
    while value:
        value, digit = divmod(value, 58)
        text = ALPHABET[digit] + text
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + text


def decode_keypair(text):
    if not 64 <= len(text) <= 88:
        sys.exit("error: expected a Base58 keypair of 64 bytes")
    value = 0
    for char in text:
        digit = ALPHABET.find(char)
        if digit < 0:
            sys.exit("error: invalid Base58 keypair")
        value = value * 58 + digit
    zeros = len(text) - len(text.lstrip("1"))
    size = (value.bit_length() + 7) // 8
    if zeros + size != 64:
        sys.exit("error: expected a Base58 keypair of 64 bytes")
    return value.to_bytes(64, "big")


def derive_seed(phrase, passphrase):
    if len(phrase.split()) not in (12, 24):
        sys.exit("error: expected a 12- or 24-word mnemonic")
    problem = check_mnemonic(phrase)
    if problem:
        sys.exit("error: " + problem)
    salt = "mnemonic" + unicodedata.normalize("NFKD", passphrase)
    seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), salt.encode(), 2048, 64)
    digest = hmac.digest(b"ed25519 seed", seed, "sha512")
    for index in SOLANA_PATH:
        data = b"\x00" + digest[:32] + (index | 0x80000000).to_bytes(4, "big")
        digest = hmac.digest(digest[32:], data, "sha512")
    return digest[:32]


def read_keypairs(text, passphrase=None):
    if text.startswith("["):
        if passphrase:
            sys.exit("error: a keypair JSON file has no mnemonic to check")
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            sys.exit("error: invalid keypair JSON")
        if len(data) != 64 or any(type(n) is not int or not 0 <= n <= 255 for n in data):
            sys.exit("error: expected a JSON array of 64 bytes")
        yield bytes(data), None
        return

    if not text:
        sys.exit("error: empty keypair file")
    lines = iter(line.strip() for line in text.splitlines() if line.strip())
    line = next(lines, "")
    used_passphrase = False
    while line:
        header = re.fullmatch(r"=== match [0-9]+ ===", line)
        if header:
            line = next(lines, "")
        address = re.fullmatch(r"address\s*:\s*(\S+)", line)
        line = next(lines, "")
        phrase = None
        if line.startswith("path"):
            if not header or line != "path        : " + PATH_TEXT:
                sys.exit("error: expected a match header and derivation path " + PATH_TEXT)
            phrase = re.fullmatch(r"mnemonic    : ([a-z]+(?: [a-z]+)*)", next(lines, ""))
            if not phrase:
                sys.exit("error: invalid or missing mnemonic")
            line = next(lines, "")
        key = re.fullmatch(r"private key\s*:\s*(\S+)", line)
        if not address or not key:
            sys.exit("error: expected an address and private key for each match")
        pair = decode_keypair(key[1])
        line = next(lines, "")
        if phrase:
            protected = line == PASSPHRASE_LINE
            if protected:
                if not passphrase:
                    sys.exit("error: this mnemonic requires a passphrase, use --ask-passphrase")
                used_passphrase = True
                line = next(lines, "")
            seed = derive_seed(phrase[1], passphrase if protected else "")
            if not hmac.compare_digest(seed, pair[:32]):
                sys.exit("error: the mnemonic or passphrase does not match the private key")
        yield pair, address[1]
    if passphrase and not used_passphrase:
        sys.exit("error: the file contains no mnemonic marked as requiring a passphrase")


def verify(keypair, saved_address):
    scalar = bytearray(hashlib.sha512(keypair[:32]).digest()[:32])
    scalar[0] &= 248
    scalar[31] &= 63
    scalar[31] |= 64
    public = encode(point_mul(int.from_bytes(scalar, "little"), base_point()))
    if public != keypair[32:]:
        sys.exit("error: the public key does not belong to the seed")
    address = base58(public)
    if saved_address is not None and saved_address != address:
        sys.exit("error: the saved address does not match the public key")
    return address


def main():
    parser = argparse.ArgumentParser(description="Independent check of Solana Ed25519 keypairs.")
    parser.add_argument("file", help="Solana CLI keypair JSON or vanity-generator Solana output file")
    parser.add_argument("--expect", help="address that a single keypair must match")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--ask-passphrase", action="store_true", help="prompt for a BIP39 passphrase without echo")
    group.add_argument("--passphrase", help="BIP39 passphrase (may appear in shell history)")
    args = parser.parse_args()

    passphrase = args.passphrase
    if args.ask_passphrase:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                passphrase = getpass.getpass("Passphrase: ")
        except (EOFError, OSError, getpass.GetPassWarning):
            sys.exit("error: cannot read a hidden passphrase from this terminal")

    try:
        with open(args.file, encoding="utf-8-sig") as handle:
            addresses = [verify(pair, saved) for pair, saved in read_keypairs(handle.read().strip(), passphrase)]
    except (OSError, UnicodeDecodeError):
        sys.exit("error: cannot read the keypair file")

    if args.expect is not None and len(addresses) != 1:
        sys.exit("error: --expect requires a file with one keypair")
    for address in addresses:
        print("address         : " + address)
    if args.expect is not None:
        if args.expect != addresses[0]:
            print("result          : MISMATCH")
            sys.exit(1)
        print("result          : MATCH")


if __name__ == "__main__":
    main()

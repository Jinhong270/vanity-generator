import argparse
import hashlib
import hmac
import sys

from verify_eth import N, check_mnemonic, keccak256, parse_private_key, point_mul, read_value

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check(payload):
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    value = int.from_bytes(data, "big")
    text = ""
    while value:
        value, digit = divmod(value, 58)
        text = ALPHABET[digit] + text
    return ALPHABET[0] * (len(data) - len(data.lstrip(b"\x00"))) + text


def address_of(key):
    x, y = point_mul(key)
    return base58check(b"\x41" + keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:])


def derive_key(phrase, passphrase):
    seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), ("mnemonic" + passphrase).encode(), 2048, 64)
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    key, chain = int.from_bytes(digest[:32], "big"), digest[32:]
    for index in (0x8000002C, 0x800000C3, 0x80000000, 0, 0):
        if index >= 0x80000000:
            data = b"\x00" + key.to_bytes(32, "big") + index.to_bytes(4, "big")
        else:
            x, y = point_mul(key)
            data = bytes([2 + (y & 1)]) + x.to_bytes(32, "big") + index.to_bytes(4, "big")
        digest = hmac.new(chain, data, hashlib.sha512).digest()
        key, chain = (int.from_bytes(digest[:32], "big") + key) % N, digest[32:]
    return key


def main():
    parser = argparse.ArgumentParser(description="Independent check of a TRON private key or recovery phrase.")
    parser.add_argument("kind", choices=["key", "mnemonic"], help="what to check")
    parser.add_argument("--expect", help="address that the result must match")
    parser.add_argument("--visible", action="store_true", help="echo what you type")
    parser.add_argument("--show-key", action="store_true", help="also print the private key derived from a recovery phrase")
    args = parser.parse_args()

    if args.kind == "key":
        key = parse_private_key(read_value("Private key (hex): ", args.visible))
        if key is None:
            sys.exit("error: not a valid secp256k1 private key (64 hexadecimal digits expected)")
    else:
        phrase = " ".join(read_value("Recovery phrase: ", args.visible).split())
        problem = check_mnemonic(phrase)
        if problem:
            sys.exit("error: " + problem)
        passphrase = read_value("Passphrase (empty for none): ", args.visible)
        key = derive_key(phrase, passphrase)
        print("path            : m/44'/195'/0'/0/0")
        if args.show_key:
            print("private key     : %064x" % key)
        else:
            print("private key     : hidden (use --show-key to print it)")

    address = address_of(key)
    print("address         : " + address)
    if args.expect:
        if args.expect == address:
            print("result          : MATCH")
        else:
            print("result          : MISMATCH")
            sys.exit(1)


if __name__ == "__main__":
    main()

import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys
import warnings

from verify_eth import WORDS, check_mnemonic
from verify_onion import base_point, encode, point_mul

CODE = {
    "v5r1": (6, "20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f"),
    "v4r2": (7, "feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0"),
}
NATIVE = "TON native"
BIP39 = "BIP39 m/44'/607'/0'"
PASSWORD = "required, not stored in this file"
FIELDS = {
    "address": "address", "raw address": "rawAddress", "wallet": "wallet", "network": "network",
    "public key": "publicKey", "private key": "secretKey",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def derive_seed(phrase, scheme, passphrase):
    words = phrase.split(" ")
    require(all(word in WORDS for word in words), "invalid mnemonic word")
    if scheme == NATIVE:
        require(len(words) == 24, "native TON phrases must have 24 words")
        empty = hmac.digest(phrase.encode(), b"", "sha512")
        if passphrase:
            marker = hashlib.pbkdf2_hmac("sha512", empty, b"TON fast seed version", 1)
            plain = hashlib.pbkdf2_hmac("sha512", empty, b"TON seed version", 390)
            require(marker[0] == 1 and plain[0] != 0, "invalid password-enabled TON phrase")
        entropy = hmac.digest(phrase.encode(), passphrase.encode(), "sha512")
        version = hashlib.pbkdf2_hmac("sha512", entropy, b"TON seed version", 390)
        require(version[0] == 0, "invalid native TON phrase or password")
        return hashlib.pbkdf2_hmac("sha512", entropy, b"TON default seed", 100000)[:32]

    require(scheme == BIP39, "unknown TON derivation")
    require(len(words) in (12, 24) and not check_mnemonic(phrase), "invalid BIP39 phrase")
    seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), ("mnemonic" + passphrase).encode(), 2048)
    digest = hmac.digest(b"ed25519 seed", seed, "sha512")
    for index in (44, 607, 0):
        data = b"\0" + digest[:32] + (index | 0x80000000).to_bytes(4, "big")
        digest = hmac.digest(digest[32:], data, "sha512")
    return digest[:32]


def public_key(seed):
    scalar = bytearray(hashlib.sha512(seed).digest()[:32])
    scalar[0] &= 248
    scalar[31] &= 63
    scalar[31] |= 64
    return encode(point_mul(int.from_bytes(scalar, "little"), base_point()))


def addresses(public, wallet, network, bounceable):
    require(wallet in CODE and network in ("mainnet", "testnet"), "unknown wallet or network")
    testnet = network == "testnet"
    depth, code_hash = CODE[wallet]
    if wallet == "v5r1":
        wallet_id = ((-3 if testnet else -239) ^ 0x80000000) & 0xffffffff
        bits = "1" + "0" * 32 + f"{wallet_id:032b}"
    else:
        bits = "0" * 32 + f"{698983191:032b}"
    bits += f"{int.from_bytes(public, 'big'):0256b}" + "0"
    payload = int((bits + "1").ljust(328, "0"), 2).to_bytes(41, "big")
    data_hash = hashlib.sha256(b"\x00\x51" + payload).digest()
    state = b"\x02\x01\x34" + depth.to_bytes(2, "big") + b"\x00\x00" + bytes.fromhex(code_hash) + data_hash
    account = hashlib.sha256(state).digest()
    tag = (0x11 if bounceable else 0x51) | (0x80 if testnet else 0)
    body = bytes([tag, 0]) + account
    checksum = binascii.crc_hqx(body, 0).to_bytes(2, "big")
    return base64.urlsafe_b64encode(body + checksum).decode(), "0:" + account.hex()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate keypair field")
        result[key] = value
    return result


def read_records(text):
    text = text.strip()
    require(text, "empty TON file")
    if text.startswith("{"):
        try:
            record = json.loads(text, object_pairs_hook=unique_pairs)
        except (ValueError, RecursionError):
            raise ValueError("invalid TON keypair JSON") from None
        require(record.keys() == set(FIELDS.values()) and all(isinstance(s, str) for s in record.values()),
                "incorrect JSON keypair fields")
        yield record
        return

    records = re.split(r"^=== match [1-9][0-9]* ===\s*$", text, flags=re.M)
    require(len(records) > 1 and not records[0], "missing TON match header")
    for block in records[1:]:
        pairs = []
        for line in block.strip().splitlines():
            field, sep, value = line.partition(":")
            name = field.strip()
            require(sep and name in (*FIELDS, "mnemonic", "derivation", "passphrase"), "unexpected TON record field")
            pairs.append((FIELDS.get(name, name), value.strip()))
        record = unique_pairs(pairs)
        require(set(FIELDS.values()) <= record.keys(), "incomplete TON wallet record")
        require(("derivation" in record) == ("mnemonic" in record), "missing derivation or mnemonic")
        if "passphrase" in record:
            require("mnemonic" in record and record["passphrase"] == PASSWORD, "invalid passphrase marker")
        yield record


def verify(record, passphrase=None):
    require(re.fullmatch(r"[0-9a-fA-F]{128}", record["secretKey"]), "expected a 64-byte Ed25519 secret key")
    private = bytes.fromhex(record["secretKey"])
    if "mnemonic" in record:
        protected = "passphrase" in record
        require(not protected or passphrase, "password required for this phrase, use --ask-passphrase")
        seed = derive_seed(record["mnemonic"], record["derivation"], passphrase if protected else "")
        require(hmac.compare_digest(seed, private[:32]), "phrase or password does not match the secret key")
    public = public_key(private[:32])
    require(public == private[32:] and public.hex() == record["publicKey"], "public key does not match the seed")
    address, raw = addresses(public, record["wallet"], record["network"], record["address"][:2] in ("EQ", "kQ"))
    require(raw == record["rawAddress"], "raw address does not match the wallet")
    require(address == record["address"], "address, tag or checksum does not match the wallet")
    return address


def verify_file(path, passphrase=None):
    if passphrase:
        require(len(passphrase) <= 255 and all(" " <= c <= "~" for c in passphrase), "invalid passphrase format")
    results = []
    used = False
    for record in read_records(Path(path).read_text(encoding="utf-8-sig")):
        results.append(verify(record, passphrase))
        used |= "passphrase" in record
    require(not passphrase or used, "file contains no password-enabled mnemonic")
    return results


def main():
    parser = argparse.ArgumentParser(description="Check TON wallet exports locally without displaying private keys.")
    parser.add_argument("file", help="TON text output or JSON keypair")
    parser.add_argument("--expect", help="expected friendly address for one wallet")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--ask-passphrase", action="store_true", help="read the TON password or BIP39 passphrase without echo")
    group.add_argument("--passphrase", help="password or passphrase (may appear in shell history)")
    args = parser.parse_args()
    password = args.passphrase
    if args.ask_passphrase:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("Passphrase: ")
        except (EOFError, OSError, getpass.GetPassWarning):
            sys.exit("error: cannot read a hidden passphrase from this terminal")
    try:
        results = verify_file(args.file, password)
        require(args.expect is None or len(results) == 1, "--expect requires one wallet")
    except (OSError, UnicodeError):
        sys.exit("error: cannot read the TON file")
    except ValueError as error:
        sys.exit("error: " + str(error))
    for address in results:
        print("address         : " + address)
    if args.expect is not None:
        if args.expect != results[0]:
            sys.exit("result          : MISMATCH")
        print("result          : MATCH")


if __name__ == "__main__":
    main()

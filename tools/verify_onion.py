import argparse
import base64
import hashlib
import os
import sys

P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P

SECRET_HEADER = b"== ed25519v1-secret: type0 ==\x00\x00\x00"
PUBLIC_HEADER = b"== ed25519v1-public: type0 ==\x00\x00\x00"


def base_point():
    y = 4 * pow(5, -1, P) % P
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x % 2:
        x = P - x
    return (x, y, 1, x * y % P)


def point_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * D * p[3] * q[3] % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_mul(k, point):
    result = (0, 1, 1, 0)
    while k:
        if k & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        k >>= 1
    return result


def encode(point):
    zi = pow(point[2], -1, P)
    x = point[0] * zi % P
    y = point[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def onion_address(public):
    checksum = hashlib.sha3_256(b".onion checksum" + public + b"\x03").digest()[:2]
    return base64.b32encode(public + checksum + b"\x03").decode().lower()


def read_key_file(path, header, size):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        sys.exit("error: cannot read " + path)
    if len(data) != len(header) + size or not data.startswith(header):
        sys.exit("error: " + path + " is not a valid Tor key file")
    return data[len(header):]


def main():
    parser = argparse.ArgumentParser(description="Independent check of a Tor v3 onion service key folder.")
    parser.add_argument("folder", help="folder with hs_ed25519_secret_key, hs_ed25519_public_key and hostname")
    parser.add_argument("--expect", help="address that the result must match")
    args = parser.parse_args()

    secret = read_key_file(os.path.join(args.folder, "hs_ed25519_secret_key"), SECRET_HEADER, 64)
    public = read_key_file(os.path.join(args.folder, "hs_ed25519_public_key"), PUBLIC_HEADER, 32)
    scalar = int.from_bytes(secret[:32], "little")
    if scalar % 8 or not 2**254 <= scalar < 2**255:
        sys.exit("error: the secret scalar is not a clamped Ed25519 scalar")
    if encode(point_mul(scalar, base_point())) != public:
        sys.exit("error: the public key does not belong to the secret key")
    address = onion_address(public) + ".onion"
    try:
        with open(os.path.join(args.folder, "hostname"), encoding="ascii") as handle:
            hostname = handle.read().strip()
    except (OSError, UnicodeDecodeError):
        sys.exit("error: cannot read the hostname file")
    if hostname != address:
        sys.exit("error: the hostname file does not match the public key")

    print("secret key      : valid and matches the public key")
    print("address         : " + address)
    if args.expect:
        expected = args.expect.strip().lower()
        if not expected.endswith(".onion"):
            expected += ".onion"
        if expected == address:
            print("result          : MATCH")
        else:
            print("result          : MISMATCH")
            sys.exit(1)


if __name__ == "__main__":
    main()

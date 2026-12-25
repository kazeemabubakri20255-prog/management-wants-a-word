import hashlib
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PRFS = ("sha512", "sha256", "whirlpool")
ITERATIONS = 500000


def xts(key, tweak, buf):
    d = Cipher(algorithms.AES(key), modes.XTS(tweak)).decryptor()
    return d.update(buf) + d.finalize()


def unlock_header(volume, password):
    salt = volume[:64]
    for prf in PRFS:
        try:
            key = hashlib.pbkdf2_hmac(prf, password.encode(), salt, ITERATIONS, 64)
        except ValueError:
            continue
        header = xts(key, b"\x00" * 16, volume[64:512])
        if header[:4] == b"VERA":
            return header
    raise SystemExit("wrong password or unsupported PRF/cipher")


def decrypt(src, dst, password):
    volume = open(src, "rb").read()
    header = unlock_header(volume, password)
    start = struct.unpack(">Q", header[44:52])[0]
    length = struct.unpack(">Q", header[52:60])[0]
    sector = struct.unpack(">I", header[64:68])[0]
    mkey = header[192:256]
    base = start // sector
    with open(dst, "wb") as out:
        for i in range(length // sector):
            off = start + i * sector
            tweak = struct.pack("<Q", base + i) + b"\x00" * 8
            out.write(xts(mkey, tweak, volume[off:off + sector]))


def main():
    if len(sys.argv) != 4:
        sys.exit(f"usage: {sys.argv[0]} <container> <output.img> <password>")
    decrypt(sys.argv[1], sys.argv[2], sys.argv[3])


if __name__ == "__main__":
    main()

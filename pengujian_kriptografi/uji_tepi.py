# uji_tepi.py
import os, hashlib, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kriptografi import generate_subkeys, encrypt_block, decrypt_block

def pad_data(data: bytes) -> bytes:
    n = 16 - (len(data) % 16)
    return data + bytes([n] * n)

def unpad_data(data: bytes) -> bytes:
    if not data or len(data) % 16 != 0:
        raise ValueError("Panjang data tidak valid")
    n = data[-1]
    if not (1 <= n <= 16) or data[-n:] != bytes([n]) * n:
        raise ValueError("Padding tidak valid")
    return data[:-n]

def enc(data, K, S):
    p = pad_data(data)
    out = bytearray()
    for i in range(0, len(p), 16):
        out.extend(encrypt_block(list(p[i:i+16]), K, S))
    return bytes(out)

def dec(data, K, S):
    out = bytearray()
    for i in range(0, len(data), 16):
        out.extend(decrypt_block(list(data[i:i+16]), K, S))
    return unpad_data(bytes(out))

key = list(b"kunciuji123".ljust(16, b"\0")[:16])
K, S = generate_subkeys(key)

for n in (0, 1, 15, 16, 17, 32, 33):
    data = open(f"file_tepi/uji_{n}_byte.bin", "rb").read()
    c = enc(data, K, S)
    hasil = dec(c, K, S)
    print(f"{n:>2} byte -> terenkripsi {len(c):>2} byte, "
          f"kembali sama={'YA' if hasil == data else 'TIDAK'}")
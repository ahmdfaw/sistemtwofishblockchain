# uji_password_salah.py
import glob, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kriptografi import generate_subkeys, encrypt_block, decrypt_block

def prepare_key(pw):
    k = pw.encode("utf-8")
    return list(k.ljust(16, b"\0")[:16])

def pad_data(d):
    n = 16 - len(d) % 16
    return d + bytes([n] * n)

def unpad_data(d):
    n = d[-1]
    if not (1 <= n <= 16) or d[-n:] != bytes([n]) * n:
        raise ValueError("padding tidak valid")
    return d[:-n]

def enc(data, pw):
    K, S = generate_subkeys(prepare_key(pw))
    p = pad_data(data)
    out = bytearray()
    for i in range(0, len(p), 16):
        out.extend(encrypt_block(list(p[i:i+16]), K, S))
    return bytes(out)

def dec_raw(data, pw):
    K, S = generate_subkeys(prepare_key(pw))
    out = bytearray()
    for i in range(0, len(data), 16):
        out.extend(decrypt_block(list(data[i:i+16]), K, S))
    return bytes(out)

BENAR, SALAH = "kunciuji123", "passwordsalah"
for pdf in sorted(glob.glob("dokumen_uji/*.pdf")):
    asli = open(pdf, "rb").read()
    c = enc(asli, BENAR)
    mentah = dec_raw(c, SALAH)
    try:
        hasil = unpad_data(mentah)
        padding = "valid"
    except ValueError:
        hasil, padding = mentah, "tidak valid"
    print(f"{os.path.basename(pdf)}: padding={padding}, "
          f"sama dengan asli={'YA' if hasil == asli else 'TIDAK'}, "
          f"diawali %PDF={'YA' if hasil.startswith(b'%PDF') else 'TIDAK'}")
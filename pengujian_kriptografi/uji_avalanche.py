# uji_avalanche.py
# Pengujian Avalanche Effect Twofish-128 (tingkat satu blok 128 bit).
#   Skenario A: ubah 1 bit pada PLAINTEXT (kunci tetap)
#   Skenario B: ubah 1 bit pada KUNCI     (plaintext tetap)
# AE (%) = jumlah bit ciphertext yang berubah / 128 x 100
# Letakkan file ini di folder yang sama dengan kriptografi.py

import csv
import os
import random
import statistics
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kriptografi import generate_subkeys, encrypt_block

JUMLAH_SAMPEL = 1000          # jumlah pasangan uji per skenario
SEED = 2026                   # agar hasil dapat diulang (hapus baris random.seed untuk acak penuh)
random.seed(SEED)


def hamming(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def acak_bytes(n):
    return bytes(random.getrandbits(8) for _ in range(n))


def balik_bit(data, posisi):
    d = bytearray(data)
    d[posisi // 8] ^= 1 << (posisi % 8)
    return bytes(d)


def enkripsi(pt, key):
    K, S = generate_subkeys(list(key))
    return encrypt_block(list(pt), K, S)


def ringkas(nama, nilai):
    print(f"{nama}")
    print(f"  Jumlah sampel : {len(nilai)}")
    print(f"  Rata-rata AE  : {statistics.mean(nilai):.2f}%")
    print(f"  Minimum       : {min(nilai):.2f}%")
    print(f"  Maksimum      : {max(nilai):.2f}%")
    print(f"  Simpangan baku: {statistics.pstdev(nilai):.2f}")
    dalam = sum(1 for v in nilai if 45 <= v <= 60)
    print(f"  Dalam 45-60%  : {dalam}/{len(nilai)} ({dalam / len(nilai) * 100:.1f}%)\n")


baris_csv = []

# ---------- Skenario A: perubahan 1 bit pada plaintext ----------
ae_a = []
for i in range(JUMLAH_SAMPEL):
    key = acak_bytes(16)
    pt = acak_bytes(16)
    pos = random.randrange(128)
    c1 = enkripsi(pt, key)
    c2 = enkripsi(balik_bit(pt, pos), key)
    beda = hamming(c1, c2)
    ae_a.append(beda / 128 * 100)
    baris_csv.append(["plaintext", i + 1, pos, beda, round(beda / 128 * 100, 2)])

# ---------- Skenario B: perubahan 1 bit pada kunci ----------
ae_b = []
for i in range(JUMLAH_SAMPEL):
    key = acak_bytes(16)
    pt = acak_bytes(16)
    pos = random.randrange(128)
    c1 = enkripsi(pt, key)
    c2 = enkripsi(pt, balik_bit(key, pos))
    beda = hamming(c1, c2)
    ae_b.append(beda / 128 * 100)
    baris_csv.append(["kunci", i + 1, pos, beda, round(beda / 128 * 100, 2)])

print("=" * 52)
print("HASIL PENGUJIAN AVALANCHE EFFECT TWOFISH-128")
print("=" * 52)
ringkas("Skenario A - perubahan 1 bit pada PLAINTEXT", ae_a)
ringkas("Skenario B - perubahan 1 bit pada KUNCI", ae_b)

with open(os.path.join(os.path.dirname(__file__), "hasil_avalanche.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["skenario", "sampel", "posisi_bit_diubah", "bit_berubah", "AE_persen"])
    w.writerows(baris_csv)
print("Data lengkap disimpan di hasil_avalanche.csv")
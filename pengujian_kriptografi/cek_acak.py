import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from twofish import Twofish   # pustaka pembanding
from kriptografi import generate_subkeys, encrypt_block, decrypt_block

N, gagal = 1000, 0
print(f"Sedang menguji {N} pasangan Key dan Plaintext acak...")

for i in range(N):
    # Buat 16-byte key dan 16-byte plaintext acak
    key, pt = os.urandom(16), os.urandom(16)
    
    # Enkripsi & dekripsi dengan fungsi kita
    K, S = generate_subkeys(key)
    mine = bytes(encrypt_block(pt, K, S))
    
    # Enkripsi dengan pustaka Twofish standar
    ref = Twofish(key).encrypt(pt)
    
    # Verifikasi: ciphertext kita harus sama persis dengan referensi,
    # dan hasil dekripsi kita harus kembali utuh ke plaintext
    if mine != ref or bytes(decrypt_block(mine, K, S)) != pt:
        gagal += 1

print(f"Hasil: {N - gagal}/{N} lulus")
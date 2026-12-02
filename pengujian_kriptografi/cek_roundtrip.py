# cek_roundtrip.py
import hashlib
import os
import glob
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kriptografi import generate_subkeys, encrypt_block, decrypt_block

# 1. Fungsi Pembantu (Sama persis dengan logika di app.py)
def prepare_key(password: str) -> list:
    """Mengubah string password menjadi kunci 16-byte."""
    key_bytes = password.encode('utf-8')
    if len(key_bytes) < 16:
        key_bytes = key_bytes.ljust(16, b'\0')
    elif len(key_bytes) > 16:
        key_bytes = key_bytes[:16]
    return list(key_bytes)

def pad_data(data: bytes) -> bytes:
    """PKCS#7 Padding agar kelipatan 16 byte."""
    padding_len = 16 - (len(data) % 16)
    return data + bytes([padding_len] * padding_len)

def encrypt_file(input_path: str, output_path: str, password: str):
    """Enkripsi file PDF blok demi blok dengan Twofish."""
    key_bytes = prepare_key(password)
    K, S = generate_subkeys(key_bytes)
    
    with open(input_path, "rb") as f:
        data = f.read()
    
    padded_data = pad_data(data)
    encrypted_data = bytearray()
    
    for i in range(0, len(padded_data), 16):
        block = padded_data[i:i+16]
        enc_block = encrypt_block(list(block), K, S)
        encrypted_data.extend(enc_block)
        
    with open(output_path, "wb") as f:
        f.write(encrypted_data)

def decrypt_file(input_path: str, output_path: str, password: str):
    """Dekripsi file PDF terenkripsi dan hilangkan padding PKCS#7."""
    key_bytes = prepare_key(password)
    K, S = generate_subkeys(key_bytes)
    
    with open(input_path, "rb") as f:
        encrypted_data = f.read()
        
    decrypted_data = bytearray()
    for i in range(0, len(encrypted_data), 16):
        block = encrypted_data[i:i+16]
        dec_block = decrypt_block(list(block), K, S)
        decrypted_data.extend(dec_block)
        
    # Unpadding PKCS#7
    if len(decrypted_data) > 0:
        pad_len = decrypted_data[-1]
        if 1 <= pad_len <= 16:
            decrypted_data = decrypted_data[:-pad_len]
            
    with open(output_path, "wb") as f:
        f.write(decrypted_data)

def sha256_file(path: str) -> str:
    """Menghitung SHA-256 dari sebuah file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()

# ==========================================
# PROSES PENGUJIAN
# ==========================================
PASSWORD = "kunciuji123"
FOLDER_INPUT = "dokumen_uji"    # atau ubah ke "uploads" jika ingin menguji file uploads
os.makedirs("hasil_uji", exist_ok=True)

# Ambil daftar file PDF (jika folder belum ada, buat foldernya terlebih dahulu)
os.makedirs(FOLDER_INPUT, exist_ok=True)
daftar_pdf = sorted(glob.glob(f"{FOLDER_INPUT}/*.pdf"))

if not daftar_pdf:
    print(f"⚠️ Folder '{FOLDER_INPUT}' masih kosong. Masukkan beberapa file PDF ke folder tersebut terlebih dahulu.")
else:
    print(f"Memulai pengujian {len(daftar_pdf)} dokumen PDF...\n")
    for pdf in daftar_pdf:
        nama = os.path.basename(pdf)
        enc_path = f"hasil_uji/{nama}.enc"
        dec_path = f"hasil_uji/dec_{nama}"

        encrypt_file(pdf, enc_path, PASSWORD)
        decrypt_file(enc_path, dec_path, PASSWORD)

        h_asli = sha256_file(pdf)
        h_dec = sha256_file(dec_path)
        sama = (h_asli == h_dec)
        beda_dari_asli = (sha256_file(enc_path) != h_asli)

        print(f"{nama}: ukuran={os.path.getsize(pdf)} B, "
              f"hash sama={'YA' if sama else 'TIDAK'}, "
              f"terenkripsi berbeda={'YA' if beda_dari_asli else 'TIDAK'}")
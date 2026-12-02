# buat_file_manipulasi.py
# Membuat salinan file terenkripsi yang dimanipulasi, untuk pengujian integritas blockchain.
# Tidak menyentuh file asli di folder uploads/.
#
# Cara pakai:
#   py buat_file_manipulasi.py uploads/ENCRYPTED_Data_Uji_10.pdf
#
# Hasilnya: folder "uji_integritas/" berisi 5 subfolder, masing-masing berisi
# SATU file dengan NAMA YANG SAMA PERSIS dengan file aslinya. Ini penting,
# karena halaman verifikasi mencari hash berdasarkan nama file. Pilih file
# dari subfolder yang sesuai saat mengunggah ke halaman verifikasi/dekripsi.

import os
import sys

if len(sys.argv) != 2:
    print("Cara pakai: py buat_file_manipulasi.py <path_file_terenkripsi_asli>")
    print("Contoh    : py buat_file_manipulasi.py uploads/ENCRYPTED_Data_Uji_10.pdf")
    sys.exit(1)

path_asli = sys.argv[1]
nama_file = os.path.basename(path_asli)

with open(path_asli, "rb") as f:
    asli = bytearray(f.read())

n_blok = len(asli) // 16
if len(asli) % 16 != 0:
    print(f"PERINGATAN: ukuran file ({len(asli)} byte) bukan kelipatan 16, "
          f"file ini mungkin bukan hasil enkripsi sistem.")
if n_blok < 8:
    print(f"PERINGATAN: file hanya {n_blok} blok, sebaiknya pakai dokumen "
          f"yang lebih besar (minimal beberapa ratus KB) agar blok tengah jelas.")

# Pilih blok di SEPERTIGA AWAL dan SEPERTIGA AKHIR (hindari blok pertama,
# karena blok pertama berisi header %PDF- yang dipakai sistem untuk
# mendeteksi kata sandi benar; dan hindari blok terakhir, karena berisi
# padding PKCS#7 yang menentukan validitas dekripsi).
blok_a = max(1, n_blok // 3)
blok_b = max(blok_a + 1, (2 * n_blok) // 3)
blok_a = min(blok_a, n_blok - 2)
blok_b = min(blok_b, n_blok - 2)
if blok_a == blok_b:
    blok_b = min(blok_a + 1, n_blok - 2)

print(f"Jumlah blok total        : {n_blok}")
print(f"Blok yang diubah (1 bit) : blok ke-{blok_a} (indeks dari 0)")
print(f"Blok yang ditukar        : blok ke-{blok_a} <-> blok ke-{blok_b}")
print(f"Blok yang dihapus        : blok ke-{blok_a}")

folder_dasar = "uji_integritas"
skenario = {}

# 1. Asli (sebagai pembanding, salinan persis)
skenario["1_file_asli"] = bytes(asli)

# 2. Ubah 1 bit pada satu byte di blok tengah
b = bytearray(asli)
posisi_byte = blok_a * 16 + 3
b[posisi_byte] ^= 0x01
skenario["2_ubah_1_bit"] = bytes(b)

# 3. Tukar dua blok 16-byte di tengah
b = bytearray(asli)
i, j = blok_a * 16, blok_b * 16
b[i:i+16], b[j:j+16] = bytes(asli[j:j+16]), bytes(asli[i:i+16])
skenario["3_tukar_blok"] = bytes(b)

# 4. Hapus satu blok 16-byte di tengah (ukuran berkurang 16 byte)
i = blok_a * 16
b = bytes(asli[:i]) + bytes(asli[i+16:])
skenario["4_hapus_blok"] = b

for sub, data in skenario.items():
    folder = os.path.join(folder_dasar, sub)
    os.makedirs(folder, exist_ok=True)
    out_path = os.path.join(folder, nama_file)
    with open(out_path, "wb") as f:
        f.write(data)
    print(f"  dibuat: {out_path}  ({len(data)} byte)")

print("\nSelesai. Unggah file dari tiap subfolder ke halaman Verifikasi")
print("(dan opsional ke halaman Dekripsi) satu per satu, dengan nama file")
print("yang sama persis seperti aslinya.")
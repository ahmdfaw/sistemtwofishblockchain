# buat_file_tepi.py
import os
os.makedirs("file_tepi", exist_ok=True)

for n in (0, 1, 15, 16, 17, 32, 33):
    with open(f"file_tepi/uji_{n}_byte.bin", "wb") as f:
        f.write(os.urandom(n))   # isi acak sepanjang n byte
    print(f"uji_{n}_byte.bin dibuat, ukuran {os.path.getsize(f'file_tepi/uji_{n}_byte.bin')} byte")
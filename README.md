# Sistem Twofish Blockchain

Project ini adalah aplikasi Flask untuk enkripsi dan verifikasi dokumen PDF menggunakan implementasi Twofish custom serta penyimpanan hash ke smart contract pada jaringan Ganache lokal.

## Struktur Folder

```text
sistemtwofishblockchain/
├── app.py                     # Entrypoint aplikasi web Flask
├── kriptografi.py             # Implementasi algoritma Twofish-128
├── database_riwayat.json      # Riwayat lokal transaksi/proses
├── .env.example               # Template konfigurasi environment
├── requirements.txt
├── blockchain/                # Smart contract & script deploy
│   ├── SistemSkripsiPDF.sol
│   └── deploy.py
├── templates/                 # Tampilan antarmuka web (index.html)
├── uploads/                   # File PDF asli, terenkripsi, dan terdekripsi
├── pengujian_kriptografi/     # Pengujian algoritma Twofish (test vector, avalanche, edge case)
└── pengujian_sistem/          # Pengujian sistem (dictionary attack, manipulasi file, enkripsi masal)
```

## Persiapan Virtual Environment

Buat virtual environment standar Python:

```powershell
python -m venv .venv
```

Aktifkan virtual environment di Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Jika PowerShell menolak eksekusi script aktivasi, jalankan PowerShell sebagai user biasa lalu gunakan:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Setelah aktif, install dependency:

```powershell
python -m pip install -r requirements.txt
```

## Konfigurasi Environment

Salin file `.env.example` menjadi `.env` di root project (atau buat manual), lalu isi konfigurasi Ganache dan alamat kontrak:

```env
GANACHE_URL=http://127.0.0.1:7545
CONTRACT_ADDRESS=alamat_contract_anda
```

File `.env` tidak disimpan ke git karena berisi konfigurasi lokal.

## Menjalankan Aplikasi

Pastikan Ganache sudah berjalan, virtual environment sudah aktif, dan dependency sudah terpasang. Jalankan aplikasi:

```powershell
python app.py
```

Aplikasi Flask akan berjalan pada alamat default:

```txt
http://127.0.0.1:5000
```

## Deploy Smart Contract

Jika perlu melakukan deploy ulang smart contract ke Ganache:

```powershell
python blockchain/deploy.py
```

Salin alamat kontrak hasil deploy ke variabel `CONTRACT_ADDRESS` di file `.env`.

## Script Pengujian

Seluruh script pengujian sebaiknya dijalankan dari folder root project agar path ke modul `kriptografi.py` dan folder `uploads/` terbaca dengan benar.

### 1. Pengujian Kriptografi (`pengujian_kriptografi/`)

Digunakan untuk memverifikasi kebenaran dan karakteristik algoritma Twofish-128:

```powershell
python pengujian_kriptografi/test_twofish.py
python pengujian_kriptografi/test_twofish2.py
python pengujian_kriptografi/cek_acak.py
python pengujian_kriptografi/uji_avalanche.py
python pengujian_kriptografi/cek_roundtrip.py
python pengujian_kriptografi/uji_password_salah.py
python pengujian_kriptografi/file_tepi.py
python pengujian_kriptografi/uji_tepi.py
```

Hasil pengujian avalanche effect tersimpan di `pengujian_kriptografi/hasil_avalanche.csv`.

### 2. Pengujian Sistem (`pengujian_sistem/`)

Digunakan untuk menguji keamanan, integritas, dan pemrosesan masal pada file PDF sistem:

```powershell
# Simulasi dictionary attack / brute-force pada file terenkripsi di uploads/
python pengujian_sistem/uji_bruteforce.py ENCRYPTED_Data_Uji_1.pdf

# Membuat salinan file termanipulasi untuk pengujian verifikasi integritas blockchain
python pengujian_sistem/buat_file_manipulasi.py uploads/ENCRYPTED_Data_Uji_1.pdf

# Enkripsi masal & analisis statistik PDF
python pengujian_sistem/enkripsi_masal.py
```

Sesuaikan data target, file di `uploads/`, Ganache, dan alamat kontrak di `.env` sesuai kebutuhan sebelum menjalankan pengujian.

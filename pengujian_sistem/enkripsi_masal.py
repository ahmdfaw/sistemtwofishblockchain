"""
Skrip Enkripsi Masal & Analisis Kriptografi Twofish-128 (Non-Web / CLI).

Memproses seluruh file PDF uji sekaligus menggunakan mesin kriptografi mandiri
(`kriptografi.py`) tanpa melalui antarmuka web, lalu menghasilkan:
1. File PDF terenkripsi (`ENCRYPTED_<nama_file>`)
2. Ringkasan analisis kriptografi di terminal
3. Laporan Excel (`.xlsx`), CSV (`.csv`), JSON detail trace (`detail_trace_twofish.json`),
   dan laporan teks (`ringkasan_analisis.txt`)
"""

import argparse
import collections
import csv
import glob
import hashlib
import json
import math
import multiprocessing
import os
import re
import time

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import kriptografi

_WORKER_K = None
_WORKER_S = None


def _init_worker(K, S):
    """Inisialisasi subkey K dan S-box S sekali per proses worker."""
    global _WORKER_K, _WORKER_S
    _WORKER_K = K
    _WORKER_S = S


def _encrypt_chunk(chunk_bytes):
    """Mengenkripsi satu potongan data (kelipatan 16 byte) di proses worker."""
    K = _WORKER_K
    S = _WORKER_S
    out = bytearray()
    for i in range(0, len(chunk_bytes), 16):
        out.extend(kriptografi.encrypt_block(list(chunk_bytes[i : i + 16]), K, S))
    return bytes(out)


def natural_sort_key(path):
    """Mengurutkan nama file secara natural agar Data_Uji_2 sebelum Data_Uji_10."""
    name = os.path.basename(path)
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", name)]


def prepare_key(password):
    """Menyesuaikan string kata sandi menjadi tepat 16 byte (128-bit) seperti app.py."""
    key_bytes = password.encode("utf-8")
    if len(key_bytes) < 16:
        key_bytes = key_bytes.ljust(16, b"\0")
    elif len(key_bytes) > 16:
        key_bytes = key_bytes[:16]
    return list(key_bytes)


def pad_data(data):
    """Menerapkan PKCS#7 padding agar panjang data kelipatan 16 byte."""
    padding_len = 16 - (len(data) % 16)
    return data + bytes([padding_len] * padding_len)


def hitung_perbedaan_bit(byte_array1, byte_array2):
    """Menghitung Hamming distance (jumlah bit yang berbeda) antar dua blok."""
    return sum(bin(b1 ^ b2).count("1") for b1, b2 in zip(byte_array1, byte_array2))


def hitung_entropi_shannon(data):
    """Menghitung entropi Shannon (bit/byte, skala 0..8) untuk mengukur keacakan."""
    if not data:
        return 0.0
    total = len(data)
    counts = collections.Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 6)


def temukan_file_uji(input_dir, pattern):
    """Mencari file PDF uji (mengecualikan file ENCRYPTED_/DECRYPTED_)."""
    kandidat = glob.glob(os.path.join(input_dir, pattern))
    hasil = []
    for path in sorted(kandidat, key=natural_sort_key):
        nama = os.path.basename(path)
        if nama.startswith(("ENCRYPTED_", "DECRYPTED_", "dec_")):
            continue
        if os.path.isfile(path):
            hasil.append(path)
    return hasil


def enkripsi_file_dengan_analisis(filepath, output_dir, key_bytes, K, S, base_key_schedule, pool=None, chunk_blocks=4096):
    """Mengenkripsi 1 file PDF dan mengembalikan hasil + detail analisis kriptografi."""
    nama_asli = os.path.basename(filepath)
    nama_enkripsi = f"ENCRYPTED_{nama_asli}"
    output_path = os.path.join(output_dir, nama_enkripsi)

    with open(filepath, "rb") as f:
        pdf_data = f.read()

    t_start = time.perf_counter()

    padded_data = pad_data(pdf_data)
    padding_bytes = len(padded_data) - len(pdf_data)
    total_blok = len(padded_data) // 16

    # Enkripsi blok pertama (16 byte) dengan full trace untuk analisis kriptografi
    twofish_trace = {"key_schedule": base_key_schedule}
    blok_pertama = list(padded_data[:16])
    cipher_blok_pertama = kriptografi.encrypt_block(blok_pertama, K, S, trace=twofish_trace)

    # Enkripsi sisa blok (paralel via Pool jika tersedia, atau sekuensial)
    sisa_data = padded_data[16:]
    encrypted_data = bytearray(cipher_blok_pertama)

    if sisa_data:
        if pool is not None and len(sisa_data) >= 65536:
            chunk_size = chunk_blocks * 16
            chunks = [sisa_data[i : i + chunk_size] for i in range(0, len(sisa_data), chunk_size)]
            for enc_chunk in pool.map(_encrypt_chunk, chunks):
                encrypted_data.extend(enc_chunk)
        else:
            for i in range(0, len(sisa_data), 16):
                encrypted_data.extend(kriptografi.encrypt_block(list(sisa_data[i : i + 16]), K, S))

    waktu_enkripsi = round(time.perf_counter() - t_start, 4)

    with open(output_path, "wb") as f:
        f.write(encrypted_data)

    # Uji Avalanche Effect Skenario A: ubah 1 bit pada blok plaintext pertama (sama seperti app.py)
    blok_ubah = list(blok_pertama)
    blok_ubah[-1] ^= 1
    cipher_ubah_pesan = kriptografi.encrypt_block(blok_ubah, K, S)
    beda_pesan = hitung_perbedaan_bit(cipher_blok_pertama, cipher_ubah_pesan)
    ava_pesan = round((beda_pesan / 128) * 100, 2)

    # Uji Avalanche Effect Skenario B: ubah 1 bit pada kunci (blok plaintext tetap)
    key_ubah = list(key_bytes)
    key_ubah[-1] ^= 1
    K_alt, S_alt = kriptografi.generate_subkeys(key_ubah)
    cipher_ubah_kunci = kriptografi.encrypt_block(blok_pertama, K_alt, S_alt)
    beda_kunci = hitung_perbedaan_bit(cipher_blok_pertama, cipher_ubah_kunci)
    ava_kunci = round((beda_kunci / 128) * 100, 2)

    ukuran_asli_byte = len(pdf_data)
    ukuran_enkripsi_byte = len(encrypted_data)
    ukuran_asli_kb = round(ukuran_asli_byte / 1024, 2)
    ukuran_enkripsi_kb = round(ukuran_enkripsi_byte / 1024, 2)
    throughput_kbs = round(ukuran_asli_kb / waktu_enkripsi, 2) if waktu_enkripsi > 0 else 0.0

    sha256_asli = hashlib.sha256(pdf_data).hexdigest()
    sha256_enkripsi = hashlib.sha256(encrypted_data).hexdigest()
    entropi_asli = hitung_entropi_shannon(pdf_data)
    entropi_enkripsi = hitung_entropi_shannon(encrypted_data)

    return {
        "filename": nama_asli,
        "encrypted_filename": nama_enkripsi,
        "output_path": output_path,
        "ukuran_asli_byte": ukuran_asli_byte,
        "ukuran_enkripsi_byte": ukuran_enkripsi_byte,
        "ukuran_kb": ukuran_asli_kb,
        "ukuran_enkripsi_kb": ukuran_enkripsi_kb,
        "padding_byte": padding_bytes,
        "total_blok": total_blok,
        "waktu_enkripsi": waktu_enkripsi,
        "throughput_kbs": throughput_kbs,
        "beda_pesan": beda_pesan,
        "ava_pesan": ava_pesan,
        "beda_kunci": beda_kunci,
        "ava_kunci": ava_kunci,
        "entropi_asli": entropi_asli,
        "entropi_enkripsi": entropi_enkripsi,
        "sha256_asli": sha256_asli,
        "sha256_enkripsi": sha256_enkripsi,
        "twofish_trace": twofish_trace,
    }


def verifikasi_roundtrip_sampel(hasil, K, S):
    """Memverifikasi blok pertama & terakhir file terenkripsi dapat didekripsi kembali persis."""
    with open(hasil["output_path"], "rb") as f:
        enc_bytes = f.read()

    if len(enc_bytes) == 0 or len(enc_bytes) % 16 != 0:
        return False, "Ukuran bukan kelipatan 16 byte"

    blok_awal = kriptografi.decrypt_block(list(enc_bytes[:16]), K, S)
    if not bytes(blok_awal).startswith(b"%PDF-"):
        return False, "Blok pertama dekripsi tidak diawali %PDF-"

    blok_akhir = kriptografi.decrypt_block(list(enc_bytes[-16:]), K, S)
    pad_len = blok_akhir[-1]
    if not (1 <= pad_len <= 16) or bytes(blok_akhir[-pad_len:]) != bytes([pad_len]) * pad_len:
        return False, "Padding PKCS#7 blok terakhir tidak valid"

    return True, "OK (%PDF- & padding PKCS#7 valid)"


def simpan_laporan_excel(hasil_list, base_key_schedule, excel_path):
    """Menyimpan laporan analisis kriptografi ke workbook Excel."""
    wb = openpyxl.Workbook()

    # Sheet 1: Ringkasan Analisis
    ws = wb.active
    ws.title = "Ringkasan Analisis"
    headers = [
        "No",
        "Nama File Asli",
        "Nama File Terenkripsi",
        "Ukuran Asli (Byte)",
        "Ukuran Asli (KB)",
        "Ukuran Terenkripsi (Byte)",
        "Ukuran Terenkripsi (KB)",
        "Padding PKCS#7 (Byte)",
        "Jumlah Blok (128-bit)",
        "Waktu Enkripsi (detik)",
        "Throughput (KB/s)",
        "Bit Berubah Plaintext (/128)",
        "Avalanche Effect Plaintext (%)",
        "Bit Berubah Kunci (/128)",
        "Avalanche Effect Kunci (%)",
        "Entropi Asli (bit/byte)",
        "Entropi Ciphertext (bit/byte)",
        "SHA-256 File Asli",
        "SHA-256 File Terenkripsi",
        "Verifikasi Dekripsi Awal/Akhir",
    ]
    ws.append(headers)

    header_fill = PatternFill(start_color="1F2937", end_color="1F2937", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    for idx, item in enumerate(hasil_list, start=1):
        ws.append([
            idx,
            item["filename"],
            item["encrypted_filename"],
            item["ukuran_asli_byte"],
            item["ukuran_kb"],
            item["ukuran_enkripsi_byte"],
            item["ukuran_enkripsi_kb"],
            item["padding_byte"],
            item["total_blok"],
            item["waktu_enkripsi"],
            item["throughput_kbs"],
            item["beda_pesan"],
            item["ava_pesan"],
            item["beda_kunci"],
            item["ava_kunci"],
            item["entropi_asli"],
            item["entropi_enkripsi"],
            item["sha256_asli"],
            item["sha256_enkripsi"],
            item.get("verifikasi", "-"),
        ])

    # Sheet 2: Key Schedule Twofish-128
    ws_ks = wb.create_sheet("Key Schedule")
    ws_ks.append(["Parameter", "Nilai"])
    ws_ks.append(["Key Asli (Hex)", base_key_schedule["original_key_hex"]])
    ws_ks.append(["Panjang Kunci (bit)", base_key_schedule["key_length_bits"]])
    ws_ks.append(["Key Words (M0..M3)", ", ".join(base_key_schedule["key_words"])])
    ws_ks.append(["Even Words (Me)", ", ".join(base_key_schedule["even_words_me"])])
    ws_ks.append(["Odd Words (Mo)", ", ".join(base_key_schedule["odd_words_mo"])])
    ws_ks.append(["S-Box Keys (S)", ", ".join(base_key_schedule["sbox_keys"])])
    ws_ks.append(["Input Whitening (K0..K3)", ", ".join(base_key_schedule["input_whitening_keys"])])
    ws_ks.append(["Output Whitening (K4..K7)", ", ".join(base_key_schedule["output_whitening_keys"])])
    ws_ks.append([])
    ws_ks.append(["Index", "Nama Subkey", "Nilai Hex"])
    for sk in base_key_schedule["subkeys"]:
        ws_ks.append([sk["index"], sk["name"], sk["value"]])

    # Sheet 3: Trace Blok Pertama & 16 Ronde Feistel
    ws_trace = wb.create_sheet("Trace Feistel Blok 1")
    ws_trace.append([
        "Nama File",
        "Plaintext Blok 1 (Hex)",
        "After Input Whitening",
        "Ronde",
        "Input State",
        "t0 = g(P0)",
        "t1 = g(ROL(P1,8))",
        "Round Keys",
        "F0",
        "F1",
        "Output Ronde",
        "Ciphertext Blok 1 (Hex)",
    ])
    for item in hasil_list:
        tr = item["twofish_trace"]
        pt_hex = tr["block_plaintext_hex"]
        iw_res = ", ".join(tr["input_whitening"]["result_words"])
        ct_hex = tr["ciphertext_hex"]
        for rnd in tr["feistel_rounds"]:
            rk = f"{rnd['round_keys']['k0']}={rnd['round_keys']['k0_value']}, {rnd['round_keys']['k1']}={rnd['round_keys']['k1_value']}"
            ws_trace.append([
                item["filename"],
                pt_hex,
                iw_res,
                rnd["round"],
                ", ".join(rnd["input_state"]),
                rnd["g_function"]["g0_output_t0"],
                rnd["g_function"]["g1_output_t1"],
                rk,
                rnd["f_values"]["F0"],
                rnd["f_values"]["F1"],
                ", ".join(rnd["output_round"]),
                ct_hex,
            ])

    wb.save(excel_path)


def simpan_laporan_csv(hasil_list, csv_path):
    """Menyimpan ringkasan metrik enkripsi & analisis kriptografi ke CSV."""
    fields = [
        "no",
        "filename",
        "encrypted_filename",
        "ukuran_asli_byte",
        "ukuran_kb",
        "ukuran_enkripsi_byte",
        "ukuran_enkripsi_kb",
        "padding_byte",
        "total_blok",
        "waktu_enkripsi",
        "throughput_kbs",
        "beda_pesan",
        "ava_pesan",
        "beda_kunci",
        "ava_kunci",
        "entropi_asli",
        "entropi_enkripsi",
        "sha256_asli",
        "sha256_enkripsi",
        "verifikasi",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for idx, item in enumerate(hasil_list, start=1):
            row = {k: item.get(k, "-") for k in fields}
            row["no"] = idx
            writer.writerow(row)


def simpan_laporan_teks(hasil_list, base_key_schedule, txt_path, password, workers):
    """Menyimpan laporan teks lengkap termasuk detail trace kriptografi."""
    lines = []
    lines.append("=" * 95)
    lines.append("LAPORAN ENKRIPSI MASAL & DETAIL ANALISIS KRIPTOGRAFI TWOFISH-128")
    lines.append("=" * 95)
    lines.append(f"Total Dokumen   : {len(hasil_list)} file")
    lines.append(f"Kata Sandi      : {password}")
    lines.append(f"Worker Proses   : {workers}")
    lines.append(f"Kunci 128-bit   : {base_key_schedule['original_key_hex']}")
    lines.append(f"Key Words (M)   : {', '.join(base_key_schedule['key_words'])}")
    lines.append(f"Me / Mo         : {', '.join(base_key_schedule['even_words_me'])} | {', '.join(base_key_schedule['odd_words_mo'])}")
    lines.append(f"S-Box Keys (S)  : {', '.join(base_key_schedule['sbox_keys'])}")
    lines.append(f"Input Whitening : {', '.join(base_key_schedule['input_whitening_keys'])}")
    lines.append(f"Output Whitening: {', '.join(base_key_schedule['output_whitening_keys'])}")
    lines.append("")

    for idx, item in enumerate(hasil_list, start=1):
        tr = item["twofish_trace"]
        lines.append("-" * 95)
        lines.append(f"[{idx}] {item['filename']} -> {item['encrypted_filename']}")
        lines.append(f"  Ukuran Asli        : {item['ukuran_kb']:.2f} KB ({item['ukuran_asli_byte']:,} B)")
        lines.append(f"  Ukuran Terenkripsi : {item['ukuran_enkripsi_kb']:.2f} KB ({item['ukuran_enkripsi_byte']:,} B) | Padding: {item['padding_byte']} B | Blok: {item['total_blok']:,}")
        lines.append(f"  Waktu Enkripsi     : {item['waktu_enkripsi']:.4f} detik ({item['throughput_kbs']:.2f} KB/s)")
        lines.append(f"  Avalanche Plaintext: {item['beda_pesan']}/128 bit berubah ({item['ava_pesan']:.2f}%)")
        lines.append(f"  Avalanche Kunci    : {item['beda_kunci']}/128 bit berubah ({item['ava_kunci']:.2f}%)")
        lines.append(f"  Entropi Shannon    : {item['entropi_asli']:.4f} -> {item['entropi_enkripsi']:.4f} bit/byte")
        lines.append(f"  SHA-256 Asli       : {item['sha256_asli']}")
        lines.append(f"  SHA-256 Enkripsi   : {item['sha256_enkripsi']}")
        lines.append(f"  Verifikasi         : {item.get('verifikasi', '-')}")
        lines.append(f"  Blok 1 Plaintext   : {tr['block_plaintext_hex']}")
        lines.append(f"  Input Whitening    : {' | '.join(tr['input_whitening']['result_words'])}")
        lines.append(f"  Output Whitening   : {' | '.join(tr['output_whitening']['result_words'])}")
        lines.append(f"  Blok 1 Ciphertext  : {tr['ciphertext_hex']}")
        lines.append("  Detail 16 Ronde Feistel (Blok 1):")
        for rnd in tr["feistel_rounds"]:
            lines.append(
                f"    Ronde {rnd['round']:2d} | In={rnd['input_state']} | "
                f"t0={rnd['g_function']['g0_output_t0']} t1={rnd['g_function']['g1_output_t1']} | "
                f"F0={rnd['f_values']['F0']} F1={rnd['f_values']['F1']} | "
                f"Out={rnd['output_round']}"
            )
        lines.append("")

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def cetak_ringkasan_terminal(hasil_list, base_key_schedule, total_waktu):
    """Menampilkan ringkasan tabel dan detail analisis kriptografi ke terminal."""
    print("\n" + "=" * 105)
    print("RINGKASAN HASIL ENKRIPSI MASAL & ANALISIS KRIPTOGRAFI TWOFISH-128")
    print("=" * 105)
    print(f"Kunci Hex (128-bit) : {base_key_schedule['original_key_hex']}")
    print(f"Input Whitening     : {', '.join(base_key_schedule['input_whitening_keys'])}")
    print(f"Output Whitening    : {', '.join(base_key_schedule['output_whitening_keys'])}")
    print(f"S-Box Keys (S)      : {', '.join(base_key_schedule['sbox_keys'])}")
    print("-" * 105)
    header = (
        f"{'No':<3} {'Nama File':<17} {'Asli(KB)':>9} {'Enc(KB)':>9} "
        f"{'Waktu(s)':>9} {'AE-Pt(%)':>9} {'AE-Key(%)':>10} {'Entropi':>15} {'Status':<8}"
    )
    print(header)
    print("-" * 105)

    for idx, item in enumerate(hasil_list, start=1):
        entropi_str = f"{item['entropi_asli']:.2f}->{item['entropi_enkripsi']:.4f}"
        status = "VALID" if str(item.get("verifikasi", "")).startswith("OK") else "CEK"
        print(
            f"{idx:<3} {item['filename']:<17} {item['ukuran_kb']:>9.2f} {item['ukuran_enkripsi_kb']:>9.2f} "
            f"{item['waktu_enkripsi']:>9.4f} {item['ava_pesan']:>8.2f}% {item['ava_kunci']:>9.2f}% "
            f"{entropi_str:>15} {status:<8}"
        )

    print("-" * 105)
    avg_ava_pt = sum(x["ava_pesan"] for x in hasil_list) / len(hasil_list)
    avg_ava_key = sum(x["ava_kunci"] for x in hasil_list) / len(hasil_list)
    avg_entropi = sum(x["entropi_enkripsi"] for x in hasil_list) / len(hasil_list)
    total_kb = sum(x["ukuran_kb"] for x in hasil_list)
    print(
        f"TOTAL/RATA-RATA     : {len(hasil_list)} file ({total_kb:.2f} KB) | "
        f"Total Waktu={total_waktu:.2f}s | Rata AE-Pt={avg_ava_pt:.2f}% | "
        f"Rata AE-Key={avg_ava_key:.2f}% | Rata Entropi Cipher={avg_entropi:.4f}"
    )
    print("=" * 105)


def main():
    parser = argparse.ArgumentParser(
        description="Enkripsi masal dokumen PDF dengan Twofish-128 & analisis kriptografi lengkap."
    )
    parser.add_argument("--input-dir", default="uploads", help="Folder sumber file PDF uji (default: uploads)")
    parser.add_argument("--pattern", default="Data_Uji_*.pdf", help="Pola nama file uji (default: Data_Uji_*.pdf)")
    parser.add_argument("--output-dir", default="hasil_enkripsi_masal", help="Folder output hasil enkripsi & laporan")
    parser.add_argument("--password", default="kunciuji123", help="Kata sandi enkripsi (default: kunciuji123)")
    parser.add_argument(
        "--workers",
        type=int,
        default=max(1, (os.cpu_count() or 4) - 2),
        help="Jumlah worker paralel multiprocessing (1 untuk single-thread seperti app.py)",
    )
    args = parser.parse_args()

    daftar_pdf = temukan_file_uji(args.input_dir, args.pattern)
    if not daftar_pdf:
        print(f"[ERROR] Tidak ditemukan file dengan pola '{args.pattern}' di folder '{args.input_dir}'.")
        return

    os.makedirs(args.output_dir, exist_ok=True)

    key_bytes = prepare_key(args.password)
    base_trace = {}
    K, S = kriptografi.generate_subkeys(key_bytes, trace=base_trace)
    base_key_schedule = base_trace["key_schedule"]

    workers = max(1, args.workers)
    print(f"Memulai enkripsi masal {len(daftar_pdf)} dokumen dari '{args.input_dir}' (workers={workers})...")

    hasil_list = []
    t_total_start = time.perf_counter()

    pool = None
    try:
        if workers > 1:
            pool = multiprocessing.Pool(processes=workers, initializer=_init_worker, initargs=(K, S))

        for idx, pdf_path in enumerate(daftar_pdf, start=1):
            nama = os.path.basename(pdf_path)
            print(f"[{idx}/{len(daftar_pdf)}] Mengenkripsi {nama}...", flush=True)
            hasil = enkripsi_file_dengan_analisis(
                pdf_path,
                args.output_dir,
                key_bytes,
                K,
                S,
                base_key_schedule,
                pool=pool,
            )
            ok, msg = verifikasi_roundtrip_sampel(hasil, K, S)
            hasil["verifikasi"] = msg
            hasil_list.append(hasil)
            print(
                f"    Selesai dalam {hasil['waktu_enkripsi']:.4f}s | "
                f"AE-Pt={hasil['beda_pesan']}/128 ({hasil['ava_pesan']:.2f}%) | "
                f"AE-Key={hasil['beda_kunci']}/128 ({hasil['ava_kunci']:.2f}%) | "
                f"Entropi={hasil['entropi_enkripsi']:.4f} | Verifikasi={msg}",
                flush=True,
            )
    finally:
        if pool is not None:
            pool.close()
            pool.join()

    total_waktu = round(time.perf_counter() - t_total_start, 4)

    excel_path = os.path.join(args.output_dir, "laporan_analisis_kriptografi.xlsx")
    csv_path = os.path.join(args.output_dir, "laporan_analisis_kriptografi.csv")
    json_path = os.path.join(args.output_dir, "detail_trace_twofish.json")
    txt_path = os.path.join(args.output_dir, "ringkasan_analisis.txt")

    simpan_laporan_excel(hasil_list, base_key_schedule, excel_path)
    simpan_laporan_csv(hasil_list, csv_path)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(hasil_list, f, indent=2, ensure_ascii=False)
    simpan_laporan_teks(hasil_list, base_key_schedule, txt_path, args.password, workers)

    cetak_ringkasan_terminal(hasil_list, base_key_schedule, total_waktu)
    print(f"\nFile hasil enkripsi & laporan disimpan di folder: {os.path.abspath(args.output_dir)}")
    print(f" - Excel : {excel_path}")
    print(f" - CSV   : {csv_path}")
    print(f" - JSON  : {json_path}")
    print(f" - Teks  : {txt_path}")


if __name__ == "__main__":
    main()

"""
=============================================================================
PENGUJIAN TEST VECTOR RESMI NIST UNTUK ALGORITMA TWOFISH
File: uji_test_vector.py
Sumber Standar Acuan:
- Twofish: A 128-Bit Block Cipher (Bruce Schneier, Doug Whiting, dkk.)
- NIST AES Candidate Submission Suite: ecb_tbl.txt (Tables KAT)
=============================================================================
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import kriptografi

# 4 Test Vector Resmi NIST (ecb_tbl.txt untuk Key Size 128-bit)
TEST_VECTORS = [
    {
        "index": "I=1",
        "deskripsi": "Kunci Nol & Plaintext Nol (Zero Key & Zero Plaintext)",
        "key_hex": "00000000000000000000000000000000",
        "pt_hex":  "00000000000000000000000000000000",
        "expected_ct_hex": "9F589F5CF6122C32B6BFEC2F2AE8C35A"
    },
    {
        "index": "I=2",
        "deskripsi": "Kunci Nol & Plaintext Berantai (PT = CT I=1)",
        "key_hex": "00000000000000000000000000000000",
        "pt_hex":  "9F589F5CF6122C32B6BFEC2F2AE8C35A",
        "expected_ct_hex": "D491DB16E7B1C39E86CB086B789F5419"
    },
    {
        "index": "I=3",
        "deskripsi": "Kunci Acak Non-Zero & Plaintext Berantai (Key = CT I=1, PT = CT I=2)",
        "key_hex": "9F589F5CF6122C32B6BFEC2F2AE8C35A",
        "pt_hex":  "D491DB16E7B1C39E86CB086B789F5419",
        "expected_ct_hex": "019F9809DE1711858FAAC3A3BA20FBC3"
    },
    {
        "index": "I=4",
        "deskripsi": "Kunci Acak Non-Zero & Plaintext Berantai (Key = CT I=2, PT = CT I=3)",
        "key_hex": "D491DB16E7B1C39E86CB086B789F5419",
        "pt_hex":  "019F9809DE1711858FAAC3A3BA20FBC3",
        "expected_ct_hex": "6363977DE839486297E661C6C9D668EB"
    }
]

def jalankan_uji_test_vectors():
    print("=" * 80)
    print("1. PENGUJIAN KESESUAIAN TEST VECTOR RESMI NIST (KNOWN ANSWER TEST)")
    print("=" * 80)
    
    semua_vektor_lolos = True
    semua_dekripsi_lolos = True

    for item in TEST_VECTORS:
        idx = item["index"]
        desc = item["deskripsi"]
        key_bytes = list(bytes.fromhex(item["key_hex"]))
        pt_bytes = list(bytes.fromhex(item["pt_hex"]))
        expected_ct = item["expected_ct_hex"].upper()

        trace_enc = {}
        K, S = kriptografi.generate_subkeys(key_bytes, trace=trace_enc)
        ct_bytes = kriptografi.encrypt_block(pt_bytes, K, S, trace=trace_enc)
        actual_ct = bytes(ct_bytes).hex().upper()

        trace_dec = {}
        dec_bytes = kriptografi.decrypt_block(ct_bytes, K, S, trace=trace_dec)
        actual_pt = bytes(dec_bytes).hex().upper()

        status_kat = "✅ COCOK (MATCH)" if actual_ct == expected_ct else "❌ GAGAL (MISMATCH)"
        status_rt = "✅ RECOVERED IDENTIK" if dec_bytes == pt_bytes else "❌ GAGAL"

        if actual_ct != expected_ct:
            semua_vektor_lolos = False
        if dec_bytes != pt_bytes:
            semua_dekripsi_lolos = False

        print(f"\n[{idx}] {desc}")
        print(f"  • KEY          : {item['key_hex']}")
        print(f"  • PT           : {item['pt_hex']}")
        print(f"  • CT Hasil     : {actual_ct}")
        print(f"  • CT Target    : {expected_ct}")
        print(f"  • Status KAT   : {status_kat}")
        print(f"  • Dekripsi PT  : {actual_pt}")
        print(f"  • Status Dekr. : {status_rt}")

    print("\n" + "=" * 80)
    print("2. PENGUJIAN INTEGRITAS & KELENGKAPAN STRUKTUR TRACE UNTUK UI WIZARD")
    print("=" * 80)

    # Uji Trace pada salah satu skenario enkripsi & dekripsi
    test_key = list(bytes.fromhex(TEST_VECTORS[0]["key_hex"]))
    test_pt = list(bytes.fromhex(TEST_VECTORS[0]["pt_hex"]))
    trace_uji_enc = {}
    K, S = kriptografi.generate_subkeys(test_key, trace=trace_uji_enc)
    ct = kriptografi.encrypt_block(test_pt, K, S, trace=trace_uji_enc)

    trace_uji_dec = {}
    pt_back = kriptografi.decrypt_block(ct, K, S, trace=trace_uji_dec)

    trace_checks = [
        ("Key Schedule: original_key_hex ada", "original_key_hex" in trace_uji_enc.get("key_schedule", {})),
        ("Key Schedule: 40 Subkeys K0-K39 lengkap", len(trace_uji_enc.get("key_schedule", {}).get("subkeys", [])) == 40),
        ("Key Schedule: 16 Round Keys ada", len(trace_uji_enc.get("key_schedule", {}).get("round_keys", [])) == 16),
        ("Key Schedule: S-Box keys ada", len(trace_uji_enc.get("key_schedule", {}).get("sbox_keys", [])) == 2),
        ("Input Whitening: operations lengkap (4 kata)", len(trace_uji_enc.get("input_whitening", {}).get("operations", [])) == 4),
        ("Feistel Network: 16 Ronde lengkap", len(trace_uji_enc.get("feistel_rounds", [])) == 16),
        ("Feistel Ronde 1: g_function, pht, f_values lengkap", all(k in trace_uji_enc["feistel_rounds"][0] for k in ["g_function", "pht", "f_values", "xor", "swap"])),
        ("Output Whitening: operations lengkap (4 kata)", len(trace_uji_enc.get("output_whitening", {}).get("operations", [])) == 4),
        ("Output Whitening Pemetaan Standar (P0 XOR K4 = C0)", trace_uji_enc["output_whitening"]["operations"][0]["state_word"] == "P0" and trace_uji_enc["output_whitening"]["operations"][0]["key"] == "K4" and trace_uji_enc["output_whitening"]["operations"][0]["cipher_word"] == "C0"),
        ("Dekripsi Trace: Input Whitening lengkap", len(trace_uji_dec.get("input_whitening", {}).get("operations", [])) == 4),
        ("Dekripsi Trace: 16 Ronde mundur lengkap", len(trace_uji_dec.get("feistel_rounds", [])) == 16),
        ("Dekripsi Trace: Output Post-whitening lengkap", len(trace_uji_dec.get("output_whitening", {}).get("operations", [])) == 4),
    ]

    semua_trace_lolos = True
    for label, valid in trace_checks:
        simbol = "✅ VALID" if valid else "❌ GAGAL"
        if not valid:
            semua_trace_lolos = False
        print(f"  • {label:<55}: {simbol}")

    print("\n" + "=" * 80)
    print("3. KESIMPULAN AKHIR")
    print("=" * 80)
    if semua_vektor_lolos and semua_dekripsi_lolos and semua_trace_lolos:
        print("🎉 STATUS: SEMUA PENGUJIAN LOLOS 100%!")
        print("   - Algoritma Twofish memenuhi 100% spesifikasi baku NIST.")
        print("   - Enkripsi dan Dekripsi bekerja sempurna secara simetris bolak-balik.")
        print("   - Struktur Trace 100% utuh dan siap ditampilkan di Web UI Wizard Skripsi.")
        return 0
    else:
        print("❌ STATUS: TERDAPAT PENGUJIAN YANG GAGAL!")
        return 1

if __name__ == "__main__":
    exit_code = jalankan_uji_test_vectors()
    sys.exit(exit_code)

# ==========================================
# MESIN KRIPTOGRAFI TWOFISH
# Implementasi mandiri berdasarkan spesifikasi Twofish
# (Schneier et al., "Twofish: A 128-Bit Block Cipher", 1998).
# Divalidasi dengan Known Answer Test Twofish untuk kunci 128-bit.
# ==========================================

# --- MODUL 1: OPERASI BITWISE DASAR & GALOIS FIELD ---

def rol(x, n, bits=32):
    """
    Rotate Left (ROL): Menggeser bit ke kiri secara sirkular.
    x    : Nilai 32-bit yang akan digeser
    n    : Jumlah bit pergeseran
    bits : Ukuran register (default 32-bit)
    """
    mask = (1 << bits) - 1
    n = n % bits
    return ((x << n) & mask) | ((x & mask) >> (bits - n))

def ror(x, n, bits=32):
    """
    Rotate Right (ROR): Menggeser bit ke kanan secara sirkular.
    """
    mask = (1 << bits) - 1
    n = n % bits
    return ((x & mask) >> n) | ((x << (bits - n)) & mask)

def gf_mult(a, b):
    """
    Perkalian dua byte (a dan b) di dalam Galois Field GF(2^8) untuk Matriks MDS.
    Menggunakan irreducible polynomial standar Twofish v(x) = x^8 + x^6 + x^5 + x^3 + 1 (0x169).
    Nilai reduksi modulo 0x100: 0x69.
    """
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        b >>= 1
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x69
    return p

def gf_mult_rs(a, b):
    """
    Perkalian dua byte di dalam Galois Field GF(2^8) untuk Matriks Reed-Solomon (RS).
    Menggunakan primitive polynomial standar Twofish w(x) = x^8 + x^6 + x^3 + x^2 + 1 (0x14D).
    Nilai reduksi modulo 0x100: 0x4D.
    """
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        b >>= 1
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x4D
    return p

# --- KONSTANTA MATRIKS TWOFISH ---

# Matriks RS (Reed-Solomon) 4x8 untuk Key Schedule
RS_MATRIX = [
    [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
    [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
    [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
    [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03]
]

# Matriks MDS (Maximum Distance Separable) 4x4
MDS_MATRIX = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B]
]

def mul_matrix_mds(col):
    """
    Perkalian matriks MDS dengan input kolom 4-byte menggunakan GF(2^8) modulo 0x169.
    """
    result = [0] * 4
    for i in range(4):
        val = 0
        for j in range(4):
            val ^= gf_mult(MDS_MATRIX[i][j], col[j])
        result[i] = val
    return result

def rs_mult(row, col):
    """
    Perkalian satu baris matriks Reed-Solomon (8 byte) dengan kolom input kunci (8 byte)
    menggunakan GF(2^8) modulo 0x14D (w(x) = x^8 + x^6 + x^3 + x^2 + 1).
    """
    res = 0
    for j in range(8):
        res ^= gf_mult_rs(row[j], col[j])
    return res

# --- MODUL 2: PEMBANGKITAN KUNCI (KEY SCHEDULE) ---

# Tabel Permutasi q0 (256 byte baku dari spesifikasi Twofish)
q0 = [
    0xA9, 0x67, 0xB3, 0xE8, 0x04, 0xFD, 0xA3, 0x76, 0x9A, 0x92, 0x80, 0x78, 0xE4, 0xDD, 0xD1, 0x38,
    0x0D, 0xC6, 0x35, 0x98, 0x18, 0xF7, 0xEC, 0x6C, 0x43, 0x75, 0x37, 0x26, 0xFA, 0x13, 0x94, 0x48,
    0xF2, 0xD0, 0x8B, 0x30, 0x84, 0x54, 0xDF, 0x23, 0x19, 0x5B, 0x3D, 0x59, 0xF3, 0xAE, 0xA2, 0x82,
    0x63, 0x01, 0x83, 0x2E, 0xD9, 0x51, 0x9B, 0x7C, 0xA6, 0xEB, 0xA5, 0xBE, 0x16, 0x0C, 0xE3, 0x61,
    0xC0, 0x8C, 0x3A, 0xF5, 0x73, 0x2C, 0x25, 0x0B, 0xBB, 0x4E, 0x89, 0x6B, 0x53, 0x6A, 0xB4, 0xF1,
    0xE1, 0xE6, 0xBD, 0x45, 0xE2, 0xF4, 0xB6, 0x66, 0xCC, 0x95, 0x03, 0x56, 0xD4, 0x1C, 0x1E, 0xD7,
    0xFB, 0xC3, 0x8E, 0xB5, 0xE9, 0xCF, 0xBF, 0xBA, 0xEA, 0x77, 0x39, 0xAF, 0x33, 0xC9, 0x62, 0x71,
    0x81, 0x79, 0x09, 0xAD, 0x24, 0xCD, 0xF9, 0xD8, 0xE5, 0xC5, 0xB9, 0x4D, 0x44, 0x08, 0x86, 0xE7,
    0xA1, 0x1D, 0xAA, 0xED, 0x06, 0x70, 0xB2, 0xD2, 0x41, 0x7B, 0xA0, 0x11, 0x31, 0xC2, 0x27, 0x90,
    0x20, 0xF6, 0x60, 0xFF, 0x96, 0x5C, 0xB1, 0xAB, 0x9E, 0x9C, 0x52, 0x1B, 0x5F, 0x93, 0x0A, 0xEF,
    0x91, 0x85, 0x49, 0xEE, 0x2D, 0x4F, 0x8F, 0x3B, 0x47, 0x87, 0x6D, 0x46, 0xD6, 0x3E, 0x69, 0x64,
    0x2A, 0xCE, 0xCB, 0x2F, 0xFC, 0x97, 0x05, 0x7A, 0xAC, 0x7F, 0xD5, 0x1A, 0x4B, 0x0E, 0xA7, 0x5A,
    0x28, 0x14, 0x3F, 0x29, 0x88, 0x3C, 0x4C, 0x02, 0xB8, 0xDA, 0xB0, 0x17, 0x55, 0x1F, 0x8A, 0x7D,
    0x57, 0xC7, 0x8D, 0x74, 0xB7, 0xC4, 0x9F, 0x72, 0x7E, 0x15, 0x22, 0x12, 0x58, 0x07, 0x99, 0x34,
    0x6E, 0x50, 0xDE, 0x68, 0x65, 0xBC, 0xDB, 0xF8, 0xC8, 0xA8, 0x2B, 0x40, 0xDC, 0xFE, 0x32, 0xA4,
    0xCA, 0x10, 0x21, 0xF0, 0xD3, 0x5D, 0x0F, 0x00, 0x6F, 0x9D, 0x36, 0x42, 0x4A, 0x5E, 0xC1, 0xE0
]

# Tabel Permutasi q1 (256 byte baku dari spesifikasi Twofish)
q1 = [
    0x75, 0xF3, 0xC6, 0xF4, 0xDB, 0x7B, 0xFB, 0xC8, 0x4A, 0xD3, 0xE6, 0x6B, 0x45, 0x7D, 0xE8, 0x4B,
    0xD6, 0x32, 0xD8, 0xFD, 0x37, 0x71, 0xF1, 0xE1, 0x30, 0x0F, 0xF8, 0x1B, 0x87, 0xFA, 0x06, 0x3F,
    0x5E, 0xBA, 0xAE, 0x5B, 0x8A, 0x00, 0xBC, 0x9D, 0x6D, 0xC1, 0xB1, 0x0E, 0x80, 0x5D, 0xD2, 0xD5,
    0xA0, 0x84, 0x07, 0x14, 0xB5, 0x90, 0x2C, 0xA3, 0xB2, 0x73, 0x4C, 0x54, 0x92, 0x74, 0x36, 0x51,
    0x38, 0xB0, 0xBD, 0x5A, 0xFC, 0x60, 0x62, 0x96, 0x6C, 0x42, 0xF7, 0x10, 0x7C, 0x28, 0x27, 0x8C,
    0x13, 0x95, 0x9C, 0xC7, 0x24, 0x46, 0x3B, 0x70, 0xCA, 0xE3, 0x85, 0xCB, 0x11, 0xD0, 0x93, 0xB8,
    0xA6, 0x83, 0x20, 0xFF, 0x9F, 0x77, 0xC3, 0xCC, 0x03, 0x6F, 0x08, 0xBF, 0x40, 0xE7, 0x2B, 0xE2,
    0x79, 0x0C, 0xAA, 0x82, 0x41, 0x3A, 0xEA, 0xB9, 0xE4, 0x9A, 0xA4, 0x97, 0x7E, 0xDA, 0x7A, 0x17,
    0x66, 0x94, 0xA1, 0x1D, 0x3D, 0xF0, 0xDE, 0xB3, 0x0B, 0x72, 0xA7, 0x1C, 0xEF, 0xD1, 0x53, 0x3E,
    0x8F, 0x33, 0x26, 0x5F, 0xEC, 0x76, 0x2A, 0x49, 0x81, 0x88, 0xEE, 0x21, 0xC4, 0x1A, 0xEB, 0xD9,
    0xC5, 0x39, 0x99, 0xCD, 0xAD, 0x31, 0x8B, 0x01, 0x18, 0x23, 0xDD, 0x1F, 0x4E, 0x2D, 0xF9, 0x48,
    0x4F, 0xF2, 0x65, 0x8E, 0x78, 0x5C, 0x58, 0x19, 0x8D, 0xE5, 0x98, 0x57, 0x67, 0x7F, 0x05, 0x64,
    0xAF, 0x63, 0xB6, 0xFE, 0xF5, 0xB7, 0x3C, 0xA5, 0xCE, 0xE9, 0x68, 0x44, 0xE0, 0x4D, 0x43, 0x69,
    0x29, 0x2E, 0xAC, 0x15, 0x59, 0xA8, 0x0A, 0x9E, 0x6E, 0x47, 0xDF, 0x34, 0x35, 0x6A, 0xCF, 0xDC,
    0x22, 0xC9, 0xC0, 0x9B, 0x89, 0xD4, 0xED, 0xAB, 0x12, 0xA2, 0x0D, 0x52, 0xBB, 0x02, 0x2F, 0xA9,
    0xD7, 0x61, 0x1E, 0xB4, 0x50, 0x04, 0xF6, 0xC2, 0x16, 0x25, 0x86, 0x56, 0x55, 0x09, 0xBE, 0x91
]

def bytes_to_word(b0, b1, b2, b3):
    """
    Menggabungkan 4 byte menjadi satu 32-bit word (Little Endian).
    """
    return (b0 & 0xFF) | ((b1 & 0xFF) << 8) | ((b2 & 0xFF) << 16) | ((b3 & 0xFF) << 24)

def word_to_bytes(word):
    """
    Memecah satu 32-bit word menjadi 4 byte (Little Endian).
    """
    return [word & 0xFF, (word >> 8) & 0xFF, (word >> 16) & 0xFF, (word >> 24) & 0xFF]

def format_word(word):
    return f"0x{word & 0xFFFFFFFF:08X}"

def format_byte_list(byte_values):
    return " ".join(f"{b & 0xFF:02X}" for b in byte_values)

def format_word_list(words):
    return [format_word(word) for word in words]

# --- MODUL 3: FUNGSI JANTUNG (h-function & PHT) ---

def h_func(X, L):
    """
    Fungsi 'h' (h-function) resmi spesifikasi Twofish Section 4.3.2.
    Memproses input 32-bit (X) melalui k tahapan permutasi q0 dan q1 yang di-XOR
    dengan array kata kunci L = (L0, ..., L_{k-1}), diikuti 1 lapisan permutasi q penutup,
    lalu dikalikan dengan Matriks MDS.
    """
    x = word_to_bytes(X)
    k = len(L)
    l_b = [word_to_bytes(l) for l in L]
    y = list(x)

    if k == 4:
        y[0] = q1[y[0]] ^ l_b[3][0]
        y[1] = q0[y[1]] ^ l_b[3][1]
        y[2] = q0[y[2]] ^ l_b[3][2]
        y[3] = q1[y[3]] ^ l_b[3][3]

    if k >= 3:
        y[0] = q1[y[0]] ^ l_b[2][0]
        y[1] = q1[y[1]] ^ l_b[2][1]
        y[2] = q0[y[2]] ^ l_b[2][2]
        y[3] = q0[y[3]] ^ l_b[2][3]

    if k >= 2:
        # Dua tahapan kunci + lapisan permutasi penutup standar Twofish:
        # y0 = q1[ q0[ q0[ y0 ] ^ l1,0 ] ^ l0,0 ]
        # y1 = q0[ q0[ q1[ y1 ] ^ l1,1 ] ^ l0,1 ]
        # y2 = q1[ q1[ q0[ y2 ] ^ l1,2 ] ^ l0,2 ]
        # y3 = q0[ q1[ q1[ y3 ] ^ l1,3 ] ^ l0,3 ]
        y[0] = q1[q0[q0[y[0]] ^ l_b[1][0]] ^ l_b[0][0]]
        y[1] = q0[q0[q1[y[1]] ^ l_b[1][1]] ^ l_b[0][1]]
        y[2] = q1[q1[q0[y[2]] ^ l_b[1][2]] ^ l_b[0][2]]
        y[3] = q0[q1[q1[y[3]] ^ l_b[1][3]] ^ l_b[0][3]]

    # Kalikan hasil substitusi akhir dengan Matriks MDS
    res = mul_matrix_mds(y)
    return bytes_to_word(res[0], res[1], res[2], res[3])

def pht(a, b):
    """
    Pseudo-Hadamard Transform (PHT):
    a' = (a + b) mod 2^32
    b' = (a + 2*b) mod 2^32
    """
    res_a = (a + b) & 0xFFFFFFFF
    res_b = (a + 2 * b) & 0xFFFFFFFF
    return res_a, res_b

def g_func(X, S):
    """
    Fungsi 'g': Variasi fungsi jantung yang memetakan input kata ke vektor S-Box S = (S_{k-1}, ..., S_0).
    g(X) = h(X, S)
    """
    return h_func(X, S)

# --- MODUL 2 (LANJUTAN): PEMBANGKITAN KUNCI (KEY SCHEDULE) ---

def generate_subkeys(key_bytes, trace=None):
    """
    Menghasilkan 40 sub-kunci (K0 - K39) dan vektor S-Box (S) sesuai spesifikasi Twofish.
    Pada penelitian ini hanya kunci 128-bit (16 byte) yang digunakan dan divalidasi.
    """
    key_bytes = list(key_bytes)
    if len(key_bytes) != 16:
        raise ValueError("Panjang kunci harus 16 byte (128-bit).")
    k = len(key_bytes) // 8  # Untuk 128-bit (16 byte) k = 2

    # 1. Pecah byte kunci menjadi 32-bit words (M)
    M = []
    for i in range(0, len(key_bytes), 4):
        M.append(bytes_to_word(key_bytes[i], key_bytes[i+1], key_bytes[i+2], key_bytes[i+3]))

    # Pisahkan menjadi kata genap (Me) dan ganjil (Mo)
    Me = [M[i] for i in range(0, len(M), 2)]
    Mo = [M[i] for i in range(1, len(M), 2)]

    # 2. Hasilkan 40 Sub-kunci (K0 sampai K39)
    rho = 0x01010101
    K = []
    for i in range(20):
        A = h_func((2 * i * rho) & 0xFFFFFFFF, Me)
        B = rol(h_func(((2 * i + 1) * rho) & 0xFFFFFFFF, Mo), 8)
        K_2i, K_2i_plus_1 = pht(A, B)
        K.append(K_2i)
        K.append(rol(K_2i_plus_1, 9))

    # 3. Hasilkan Key-Dependent S-Box (S) menggunakan perkalian Matriks RS (polinomial 0x14D)
    # Vektor S disusun dalam urutan terbalik: S = (S_{k-1}, S_{k-2}, ..., S_0)
    S = []
    for i in range(k - 1, -1, -1):
        s_word = []
        start_idx = i * 8
        col = key_bytes[start_idx : start_idx + 8]
        for j in range(4):
            s_word.append(rs_mult(RS_MATRIX[j], col))
        S.append(bytes_to_word(s_word[0], s_word[1], s_word[2], s_word[3]))

    if trace is not None:
        trace["key_schedule"] = {
            "original_key_hex": format_byte_list(key_bytes),
            "key_length_bits": len(key_bytes) * 8,
            "key_words": format_word_list(M),
            "even_words_me": format_word_list(Me),
            "odd_words_mo": format_word_list(Mo),
            "subkeys": [
                {"index": idx, "name": f"K{idx}", "value": format_word(value)}
                for idx, value in enumerate(K)
            ],
            "input_whitening_keys": format_word_list(K[:4]),
            "output_whitening_keys": format_word_list(K[4:8]),
            "round_keys": [
                {
                    "round": i + 1,
                    "k0_index": 2 * i + 8,
                    "k0": format_word(K[2 * i + 8]),
                    "k1_index": 2 * i + 9,
                    "k1": format_word(K[2 * i + 9]),
                }
                for i in range(16)
            ],
            "sbox_keys": format_word_list(S),
        }

    return K, S

# --- MODUL 4: PROSES UTAMA (ENKRIPSI & DEKRIPSI BLOK) ---

def encrypt_block(plaintext_bytes, K, S, trace=None):
    """
    Enkripsi 1 blok data (16 byte / 128-bit) menggunakan algoritma Twofish.
    """
    plaintext_bytes = list(plaintext_bytes)
    P = []
    for i in range(0, 16, 4):
        P.append(bytes_to_word(plaintext_bytes[i], plaintext_bytes[i+1], plaintext_bytes[i+2], plaintext_bytes[i+3]))

    if trace is not None:
        trace["block_plaintext_hex"] = format_byte_list(plaintext_bytes)
        trace["input_whitening"] = {
            "plaintext_words": format_word_list(P),
            "whitening_keys": format_word_list(K[:4]),
            "operations": [],
        }

    # 1. Input Whitening (XOR dengan K0 - K3)
    for i in range(4):
        before = P[i]
        P[i] ^= K[i]
        if trace is not None:
            trace["input_whitening"]["operations"].append({
                "word": f"P{i}",
                "plaintext_word": format_word(before),
                "key": f"K{i}",
                "key_value": format_word(K[i]),
                "result": format_word(P[i]),
                "formula": f"{format_word(before)} XOR {format_word(K[i])} = {format_word(P[i])}",
            })

    if trace is not None:
        trace["input_whitening"]["result_words"] = format_word_list(P)
        trace["feistel_rounds"] = []

    # 2. 16 Putaran Jaringan Feistel
    for r in range(16):
        if trace is not None:
            round_input = P.copy()
        t0 = g_func(P[0], S)
        g1_input = rol(P[1], 8)
        t1 = g_func(g1_input, S)

        F0 = (t0 + t1 + K[2 * r + 8]) & 0xFFFFFFFF
        F1 = (t0 + 2 * t1 + K[2 * r + 9]) & 0xFFFFFFFF

        if trace is not None:
            pht0 = (t0 + t1) & 0xFFFFFFFF
            pht1 = (t0 + 2 * t1) & 0xFFFFFFFF
            right0_before = P[2]
            right1_before = P[3]
            xor0 = P[2] ^ F0
            rot1 = rol(P[3], 1)

        P[2] = ror(P[2] ^ F0, 1)
        P[3] = rol(P[3], 1) ^ F1

        if trace is not None:
            state_before_swap = P.copy()
        swapped = r < 15

        # Swap kedua separuh blok untuk putaran berikutnya (kecuali pada putaran ke-16)
        if r < 15:
            P[0], P[1], P[2], P[3] = P[2], P[3], P[0], P[1]

        if trace is not None:
            trace["feistel_rounds"].append({
                "round": r + 1,
                "input_left": format_word_list(round_input[:2]),
                "input_right": format_word_list(round_input[2:]),
                "input_state": format_word_list(round_input),
                "g_function": {
                    "g0_input": format_word(round_input[0]),
                    "g1_input": format_word(g1_input),
                    "g0_output_t0": format_word(t0),
                    "g1_output_t1": format_word(t1),
                },
                "pht": {
                    "pht0": format_word(pht0),
                    "pht1": format_word(pht1),
                    "description": "PHT digabung dalam perhitungan F0 dan F1 pada source code.",
                },
                "round_keys": {
                    "k0": f"K{2 * r + 8}",
                    "k0_value": format_word(K[2 * r + 8]),
                    "k1": f"K{2 * r + 9}",
                    "k1_value": format_word(K[2 * r + 9]),
                },
                "f_values": {
                    "F0": format_word(F0),
                    "F1": format_word(F1),
                    "F0_formula": f"{format_word(t0)} + {format_word(t1)} + {format_word(K[2 * r + 8])}",
                    "F1_formula": f"{format_word(t0)} + 2*{format_word(t1)} + {format_word(K[2 * r + 9])}",
                },
                "xor": {
                    "right0_before": format_word(right0_before),
                    "right1_before": format_word(right1_before),
                    "right0_xor_f0": format_word(xor0),
                    "right0_after_ror1": format_word(state_before_swap[2]),
                    "right1_rol1": format_word(rot1),
                    "right1_after_xor_f1": format_word(state_before_swap[3]),
                    "right0_formula": f"ROR(({format_word(right0_before)} XOR {format_word(F0)}), 1)",
                    "right1_formula": f"ROL({format_word(right1_before)}, 1) XOR {format_word(F1)}",
                },
                "swap": {
                    "applied": swapped,
                    "before_swap": format_word_list(state_before_swap),
                    "after_swap": format_word_list(P),
                },
                "output_round": format_word_list(P),
            })

    # 3. Output Whitening (XOR dengan K4 - K7) sesuai spesifikasi Twofish:
    # C0 = P0 XOR K4, C1 = P1 XOR K5, C2 = P2 XOR K6, C3 = P3 XOR K7
    if trace is not None:
        trace["output_whitening"] = {
            "state_before_output_whitening": format_word_list(P),
            "whitening_keys": format_word_list(K[4:8]),
            "operations": [],
        }

    C = [0] * 4
    for i in range(4):
        C[i] = P[i] ^ K[i + 4]
        if trace is not None:
            trace["output_whitening"]["operations"].append({
                "cipher_word": f"C{i}",
                "state_word": f"P{i}",
                "state_value": format_word(P[i]),
                "key": f"K{i + 4}",
                "key_value": format_word(K[i + 4]),
                "result": format_word(C[i]),
                "formula": f"{format_word(P[i])} XOR {format_word(K[i + 4])} = {format_word(C[i])}",
            })

    if trace is not None:
        trace["output_whitening"]["result_words"] = format_word_list(C)

    # 4. Susun kembali menjadi byte array (Little Endian)
    ciphertext = []
    for i in range(4):
        ciphertext.extend(word_to_bytes(C[i]))

    if trace is not None:
        trace["ciphertext_hex"] = format_byte_list(ciphertext)
        trace["ciphertext_words"] = format_word_list(C)
        trace["block_ciphertext_hex"] = format_byte_list(ciphertext)

    return ciphertext

def decrypt_block(ciphertext_bytes, K, S, trace=None):
    """
    Dekripsi 1 blok data (16 byte / 128-bit) menggunakan algoritma Twofish.
    Membalikkan proses enkripsi secara eksak.
    """
    ciphertext_bytes = list(ciphertext_bytes)
    C = []
    for i in range(0, 16, 4):
        C.append(bytes_to_word(ciphertext_bytes[i], ciphertext_bytes[i+1], ciphertext_bytes[i+2], ciphertext_bytes[i+3]))

    if trace is not None:
        trace["block_ciphertext_hex"] = format_byte_list(ciphertext_bytes)
        trace["ciphertext_words"] = format_word_list(C)
        trace["input_whitening"] = {
            "ciphertext_words": format_word_list(C),
            "plaintext_words": format_word_list(C),
            "whitening_keys": format_word_list(K[4:8]),
            "operations": [],
        }

    # 1. Input Pre-whitening dekripsi (kebalikan dari Output Whitening enkripsi):
    # P0 = C0 XOR K4, P1 = C1 XOR K5, P2 = C2 XOR K6, P3 = C3 XOR K7
    P = [0] * 4
    for i in range(4):
        P[i] = C[i] ^ K[i + 4]
        if trace is not None:
            trace["input_whitening"]["operations"].append({
                "word": f"P{i}",
                "plaintext_word": format_word(C[i]),
                "ciphertext_word": format_word(C[i]),
                "cipher_word": f"C{i}",
                "key": f"K{i + 4}",
                "key_value": format_word(K[i + 4]),
                "result": format_word(P[i]),
                "formula": f"{format_word(C[i])} XOR {format_word(K[i + 4])} = {format_word(P[i])}",
            })

    if trace is not None:
        trace["input_whitening"]["result_words"] = format_word_list(P)
        trace["feistel_rounds"] = []

    # 2. 16 Putaran Jaringan Feistel (Berjalan Mundur dari ronde 15 ke 0)
    for r in range(15, -1, -1):
        # Swap mundur jika ronde sebelumnya telah diswap pada enkripsi (r < 15)
        swapped = r < 15
        if r < 15:
            P[0], P[1], P[2], P[3] = P[2], P[3], P[0], P[1]

        if trace is not None:
            round_input = P.copy()
        t0 = g_func(P[0], S)
        g1_input = rol(P[1], 8)
        t1 = g_func(g1_input, S)

        F0 = (t0 + t1 + K[2 * r + 8]) & 0xFFFFFFFF
        F1 = (t0 + 2 * t1 + K[2 * r + 9]) & 0xFFFFFFFF

        if trace is not None:
            pht0 = (t0 + t1) & 0xFFFFFFFF
            pht1 = (t0 + 2 * t1) & 0xFFFFFFFF
            right0_before = P[2]
            right1_before = P[3]

        # Operasi inversi ROR dan ROL Feistel:
        # P2 = ROL(P2', 1) XOR F0
        # P3 = ROR(P3' XOR F1, 1)
        P[2] = rol(P[2], 1) ^ F0
        P[3] = ror(P[3] ^ F1, 1)

        if trace is not None:
            state_after_round = P.copy()

        if trace is not None:
            trace["feistel_rounds"].append({
                "round": 16 - r,
                "encryption_round": r + 1,
                "input_left": format_word_list(round_input[:2]),
                "input_right": format_word_list(round_input[2:]),
                "input_state": format_word_list(round_input),
                "g_function": {
                    "g0_input": format_word(round_input[0]),
                    "g1_input": format_word(g1_input),
                    "g0_output_t0": format_word(t0),
                    "g1_output_t1": format_word(t1),
                },
                "pht": {
                    "pht0": format_word(pht0),
                    "pht1": format_word(pht1),
                    "description": "PHT digabung dalam perhitungan F0 dan F1 pada source code.",
                },
                "round_keys": {
                    "k0": f"K{2 * r + 8}",
                    "k0_value": format_word(K[2 * r + 8]),
                    "k1": f"K{2 * r + 9}",
                    "k1_value": format_word(K[2 * r + 9]),
                },
                "f_values": {
                    "F0": format_word(F0),
                    "F1": format_word(F1),
                    "F0_formula": f"{format_word(t0)} + {format_word(t1)} + {format_word(K[2 * r + 8])}",
                    "F1_formula": f"{format_word(t0)} + 2*{format_word(t1)} + {format_word(K[2 * r + 9])}",
                },
                "xor": {
                    "right0_before": format_word(right0_before),
                    "right1_before": format_word(right1_before),
                    "right0_formula": f"ROL({format_word(right0_before)}, 1) XOR {format_word(F0)}",
                    "right1_formula": f"ROR(({format_word(right1_before)} XOR {format_word(F1)}), 1)",
                },
                "swap": {
                    "applied": swapped,
                    "before_swap": format_word_list(round_input),
                    "after_swap": format_word_list(state_after_round),
                },
                "output_round": format_word_list(state_after_round),
            })

    # 3. Output Post-whitening dekripsi (kebalikan dari Input Whitening enkripsi):
    # P_final = P XOR K[0..3]
    if trace is not None:
        trace["output_whitening"] = {
            "state_before_output_whitening": format_word_list(P),
            "whitening_keys": format_word_list(K[:4]),
            "operations": [],
        }

    for i in range(4):
        before = P[i]
        P[i] ^= K[i]
        if trace is not None:
            trace["output_whitening"]["operations"].append({
                "cipher_word": f"P{i}",
                "state_word": f"P{i}",
                "state_value": format_word(before),
                "key": f"K{i}",
                "key_value": format_word(K[i]),
                "result": format_word(P[i]),
                "formula": f"{format_word(before)} XOR {format_word(K[i])} = {format_word(P[i])}",
            })

    if trace is not None:
        trace["output_whitening"]["result_words"] = format_word_list(P)

    # 4. Susun kembali menjadi byte array (Little Endian)
    plaintext = []
    for i in range(4):
        plaintext.extend(word_to_bytes(P[i]))

    if trace is not None:
        trace["plaintext_hex"] = format_byte_list(plaintext)
        trace["plaintext_words"] = format_word_list(P)
        trace["ciphertext_hex"] = format_byte_list(plaintext)
        trace["block_plaintext_hex"] = format_byte_list(plaintext)

    return plaintext

if __name__ == "__main__":
    print("=" * 60)
    print("MESIN KRIPTOGRAFI TWOFISH")
    print("=" * 60)

    # Uji verifikasi mandiri menggunakan Known Answer Test Twofish (I=1, kunci 128-bit)
    key_test = [0x00] * 16
    pt_test = [0x00] * 16
    expected_ct = "9F589F5CF6122C32B6BFEC2F2AE8C35A"

    trace_test = {}
    K, S = generate_subkeys(key_test, trace=trace_test)
    ct = encrypt_block(pt_test, K, S, trace=trace_test)
    ct_hex = bytes(ct).hex().upper()

    trace_dec = {}
    pt_dec = decrypt_block(ct, K, S, trace=trace_dec)
    pt_dec_hex = bytes(pt_dec).hex().upper()

    print(f"[KAT Twofish I=1] Kunci    : {bytes(key_test).hex().upper()}")
    print(f"[KAT Twofish I=1] Plaintext: {bytes(pt_test).hex().upper()}")
    print(f"[KAT Twofish I=1] Cipher   : {ct_hex}")
    print(f"[KAT Twofish I=1] Expected : {expected_ct}")
    print(f"[KAT Twofish I=1] Dekripsi : {pt_dec_hex}")

    if ct_hex == expected_ct and pt_dec == pt_test:
        print("\nSTATUS: SUKSES. Implementasi sesuai Known Answer Test Twofish.")
    else:
        print("\nSTATUS: GAGAL. Output tidak cocok dengan Known Answer Test Twofish.")
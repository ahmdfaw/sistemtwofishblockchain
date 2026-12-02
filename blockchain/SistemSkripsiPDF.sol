// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SistemSkripsiPDF {
    // 1. Alamat dompet utama (backend Python) yang berhak menyimpan hash
    address public owner;

    // 2. Penyimpanan hash dokumen (ID Dokumen => Hash SHA-256 file terenkripsi)
    mapping(string => string) private documentHashes;

    // 3. Log kejadian: pengirim dan waktu tercatat pada setiap penyimpanan hash
    event HashTersimpan(
        string idDokumen,
        string hashPDF,
        address pengirim,
        uint256 waktu
    );

    // 4. Dijalankan sekali saat deploy: pendeploy menjadi owner
    constructor() {
        owner = msg.sender;
    }

    // 5. Hanya owner yang boleh menyimpan hash
    modifier onlyOwner() {
        require(msg.sender == owner, "Akses Ditolak: Anda bukan sistem resmi!");
        _;
    }

    // 6. Simpan hash. Satu ID hanya dapat dicatat satu kali (write-once).
    function simpanHashDokumen(
        string memory idDokumen,
        string memory hashPDF
    ) public onlyOwner {
        require(
            bytes(documentHashes[idDokumen]).length == 0,
            "ID dokumen sudah terdaftar"
        );
        documentHashes[idDokumen] = hashPDF;
        emit HashTersimpan(idDokumen, hashPDF, msg.sender, block.timestamp);
    }

    // 7. Lihat hash (terbuka untuk verifikasi)
    function ambilHashDokumen(
        string memory idDokumen
    ) public view returns (string memory) {
        return documentHashes[idDokumen];
    }
}

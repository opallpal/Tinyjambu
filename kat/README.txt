Letakkan berkas Known-Answer Test (KAT) RESMI di folder ini, lalu jalankan:

    python kat_check.py

Nama berkas standar paket submisi NIST Lightweight Cryptography (format "Count/Key/Nonce/PT/AD/CT"):

    ASCON-128      ->  LWC_AEAD_KAT_128_128.txt
    TinyJAMBU-128  ->  LWC_AEAD_KAT_128_96.txt

Ambil dari paket submisi resmi masing-masing algoritma (situs NIST LWC / repositori resmi
perancangnya). Jangan menulis vektor dari ingatan atau dari sumber yang tidak jelas.

Selama berkas TinyJAMBU di sini belum ada dan lolos, hasil TinyJAMBU TIDAK boleh diklaim
sebagai implementasi standar di skripsi. Untuk data skripsi, jalankan benchmark dengan:

    python run_benchmark.py --require-kat

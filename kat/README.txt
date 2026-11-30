Berkas Known-Answer Test (KAT) format NIST LWC (Count/Key/Nonce/PT/AD/CT, CT = ciphertext||tag).

LWC_AEAD_KAT_128_128.txt  -> ASCON-AEAD128 (NIST SP 800-232)
    Sumber : https://github.com/ascon/ascon-c, crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt
    Commit : 446347f21b209f3921c65ece70027c366cbe1693
    Status : berkas resmi dari tim perancang ASCON.

TinyJAMBU-128_v2_rweather-lwc-finalists.txt  -> TinyJAMBU-128 v2
    Sumber : https://github.com/rweather/lwc-finalists, test/kat/TinyJAMBU-128.txt
    Commit : 77b23e672543df736bdcc8577590e8957fe0c58c
    Status : SALINAN PIHAK KETIGA (Rhys Weatherley), bukan berkas yang diunduh langsung dari NIST.
             Isinya untuk TinyJAMBU v2 (P640 pada nonce/AD/tag-2). Catatan: repo rweather/lightweight-crypto
             yang lama berisi vektor TinyJAMBU v1 (P384) dan TIDAK cocok dengan v2.
    Saran  : unduh paket submisi final-round TinyJAMBU dari situs NIST LWC, letakkan
             LWC_AEAD_KAT_128_96.txt di folder ini (akan dipakai lebih dulu), lalu jalankan ulang
             kat_check.py dan kat_serial.py. Untuk skripsi, sebutkan berkas mana yang dipakai.

Menjalankan:
    python kat_check.py                                   # implementasi Python di PC
    python esp32/pc_tools/kat_serial.py --port COM5       # implementasi C DI ESP32 (yang dipakai benchmark)

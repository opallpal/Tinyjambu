# Ringkasan analisis dua papan: ASCON (papan A) vs TinyJAMBU (papan B)

- Percobaan: ASCON 31, TinyJAMBU 31, masing-masing 1000 operasi per kombinasi
- Papan A: f = 240.00 MHz terukur, C0 = 1 siklus | Papan B: f = 240.00 MHz terukur, C0 = 1 siklus
- Nilai ekstrem (> 3 x median blok), ditandai tidak dibuang: ASCON 0, TinyJAMBU 0

## Validitas payload BME280 (rekaman yang dipakai sebagai plaintext)

- Papan A bme_records.csv: 100 bacaan, 0 di luar rentang fisik
- Papan A bme_records_chan_uart.csv: 100 bacaan, 0 di luar rentang fisik
- Papan B bme_records.csv: 100 bacaan, 0 di luar rentang fisik
- Papan B bme_records_chan_uart.csv: 100 bacaan, 0 di luar rentang fisik

## Statistik deskriptif per kombinasi (semua operasi)

| algoritma | payload | ukuran_B | operasi | N | median_us | rata2_us | sd_us | min_us | maks_us | siklus_per_byte | throughput_bps | ekstrem_n |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ASCON-AEAD128 | BME16 | 16 | enkripsi | 31000 | 44.467 | 44.485 | 0.082 | 44.467 | 45.558 | 667.000 | 2878560.720 | 0 |
| ASCON-AEAD128 | BME64 | 64 | enkripsi | 31000 | 76.992 | 77.022 | 0.105 | 76.992 | 77.475 | 288.719 | 6650070.354 | 0 |
| ASCON-AEAD128 | BME256 | 256 | enkripsi | 31000 | 207.092 | 207.168 | 0.154 | 207.092 | 207.583 | 194.148 | 9889340.469 | 0 |
| ASCON-AEAD128 | BME16 | 16 | dekripsi | 31000 | 45.758 | 45.776 | 0.084 | 45.758 | 46.654 | 686.375 | 2797304.680 | 0 |
| ASCON-AEAD128 | BME64 | 64 | dekripsi | 31000 | 78.346 | 78.377 | 0.107 | 78.346 | 79.242 | 293.797 | 6535127.373 | 0 |
| ASCON-AEAD128 | BME256 | 256 | dekripsi | 31000 | 208.696 | 208.777 | 0.158 | 208.696 | 209.596 | 195.652 | 9813324.815 | 0 |
| TinyJAMBU-128 | BME16 | 16 | enkripsi | 31000 | 47.275 | 47.296 | 0.094 | 47.275 | 48.163 | 709.125 | 2707562.136 | 0 |
| TinyJAMBU-128 | BME64 | 64 | enkripsi | 31000 | 104.625 | 104.673 | 0.138 | 104.625 | 105.104 | 392.344 | 4893667.861 | 0 |
| TinyJAMBU-128 | BME256 | 256 | enkripsi | 31000 | 334.025 | 334.176 | 0.214 | 334.025 | 334.508 | 313.148 | 6131277.599 | 0 |
| TinyJAMBU-128 | BME16 | 16 | dekripsi | 31000 | 47.704 | 47.726 | 0.096 | 47.704 | 49.217 | 715.562 | 2683203.773 | 0 |
| TinyJAMBU-128 | BME64 | 64 | dekripsi | 31000 | 105.054 | 105.102 | 0.138 | 105.054 | 105.537 | 393.953 | 4873676.278 | 0 |
| TinyJAMBU-128 | BME256 | 256 | dekripsi | 31000 | 334.454 | 334.607 | 0.214 | 334.454 | 334.933 | 313.551 | 6123410.034 | 0 |

## Uji beda independen waktu kripto (median tiap percobaan, Holm per keluarga)

| payload | operasi | n_ASCON | n_TinyJAMBU | rata2_median_ASCON_us | rata2_median_TinyJAMBU_us | R | perubahan_pct | median_selisih | ci95_bawah | ci95_atas | shapiro_p_ASCON | shapiro_p_TinyJAMBU | uji | p | p_holm | signifikan_holm_0_05 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| BME16 | enkripsi | 31 | 31 | 44.4667 | 47.2750 | 1.0632 | 6.3156 | 2.8083 | 2.8083 | 2.8083 | 0.0000 | 0.0000 | Mann-Whitney U | 0.0000 | 0.0000 | True |
| BME16 | dekripsi | 31 | 31 | 45.7583 | 47.7042 | 1.0425 | 4.2524 | 1.9458 | 1.9458 | 1.9458 | 0.0000 | 0.0000 | Mann-Whitney U | 0.0000 | 0.0000 | True |
| BME64 | enkripsi | 31 | 31 | 76.9917 | 104.6250 | 1.3589 | 35.8913 | 27.6333 | 27.6333 | 27.6333 | 0.0000 | 0.0000 | Mann-Whitney U | 0.0000 | 0.0000 | True |
| BME64 | dekripsi | 31 | 31 | 78.3458 | 105.0542 | 1.3409 | 34.0903 | 26.7083 | 26.7083 | 26.7083 | 0.0000 | 0.0000 | Mann-Whitney U | 0.0000 | 0.0000 | True |
| BME256 | enkripsi | 31 | 31 | 207.0917 | 334.0250 | 1.6129 | 61.2933 | 126.9333 | 126.9333 | 126.9333 | 0.0000 | 0.0000 | Mann-Whitney U | 0.0000 | 0.0000 | True |
| BME256 | dekripsi | 31 | 31 | 208.6958 | 334.4542 | 1.6026 | 60.2591 | 125.7583 | 125.7583 | 125.7583 | 0.0000 | 0.0000 | Mann-Whitney U | 0.0000 | 0.0000 | True |

## Model biaya t(L) = a + b·L (payload BME280 16/64/256 B)

| algoritma | operasi | n_titik | a_us | a_ci95 | b_us_per_byte | b_ci95 | R2 |
|---|---|---|---|---|---|---|---|
| ASCON-AEAD128 | dec | 93 | 34.89583 | 0.00000 | 0.67891 | 0.00000 | 1.00000 |
| ASCON-AEAD128 | enc | 93 | 33.62500 | 0.00000 | 0.67760 | 0.00000 | 1.00000 |
| TinyJAMBU-128 | dec | 93 | 28.58750 | 0.00000 | 1.19479 | 0.00000 | 1.00000 |
| TinyJAMBU-128 | enc | 93 | 28.15833 | 0.00000 | 1.19479 | 0.00000 | 1.00000 |

## Overhead ukuran

| algoritma | ukuran_plaintext_B | nonce_B | tag_B | paket_B | overhead_pct |
|---|---|---|---|---|---|
| ASCON-AEAD128 | 16 | 16 | 16 | 48 | 200.00 |
| ASCON-AEAD128 | 64 | 16 | 16 | 96 | 50.00 |
| ASCON-AEAD128 | 256 | 16 | 16 | 288 | 12.50 |
| TinyJAMBU-128 | 16 | 12 | 8 | 36 | 125.00 |
| TinyJAMBU-128 | 64 | 12 | 8 | 84 | 31.25 |
| TinyJAMBU-128 | 256 | 12 | 8 | 276 | 7.81 |

## Uji kanal UART (CHAN): RTT kirim-ACK

| algoritma | payload | ukuran_B | N | timeout | tautan_putus | paket_B | rtt_median_us | rtt_rata2_us | rtt_sd_us | rtt_maks_us |
|---|---|---|---|---|---|---|---|---|---|---|
| ASCON-AEAD128 | BME16 | 16 | 31000 | 0 | 0 | 48 | 13590.00 | 13567.58 | 159.74 | 15747 |
| ASCON-AEAD128 | BME64 | 64 | 31000 | 0 | 0 | 96 | 21968.00 | 21964.64 | 169.94 | 24750 |
| ASCON-AEAD128 | BME256 | 256 | 31000 | 0 | 0 | 288 | 55478.00 | 55473.12 | 156.98 | 57492 |
| TinyJAMBU-128 | BME16 | 16 | 31000 | 0 | 0 | 36 | 11414.00 | 11425.63 | 209.13 | 12879 |
| TinyJAMBU-128 | BME64 | 64 | 31000 | 0 | 0 | 84 | 19732.00 | 19744.62 | 184.53 | 20897 |
| TinyJAMBU-128 | BME256 | 256 | 31000 | 0 | 0 | 276 | 53244.00 | 53258.40 | 188.02 | 54341 |

### Uji beda independen RTT (Holm)

| kanal | payload | n_ASCON | n_TinyJAMBU | rata2_median_ASCON_us | rata2_median_TinyJAMBU_us | R | perubahan_pct | median_selisih | ci95_bawah | ci95_atas | shapiro_p_ASCON | shapiro_p_TinyJAMBU | uji | p | p_holm | signifikan_holm_0_05 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| UART | BME16 | 31 | 31 | 13576.9516 | 11424.4355 | 0.8415 | -15.8542 | -2192.5000 | -2220.5000 | -2169.9750 | 0.0000 | 0.0011 | Mann-Whitney U | 0.0000 | 0.0000 | True |
| UART | BME64 | 31 | 31 | 21966.3710 | 19749.0806 | 0.8991 | -10.0940 | -2256.0000 | -2284.5000 | -2200.4375 | 0.0001 | 0.0015 | Mann-Whitney U | 0.0000 | 0.0000 | True |
| UART | BME256 | 31 | 31 | 55478.7581 | 53262.8226 | 0.9601 | -3.9942 | -2256.0000 | -2275.0000 | -2189.0000 | 0.0003 | 0.0026 | Mann-Whitney U | 0.0000 | 0.0000 | True |

## Batasan interpretasi

- Algoritma dan papan berbeda sekaligus: selisih waktu memuat pengaruh algoritma DAN pengaruh unit papan (chip, kristal, jalur daya). Untuk memisahkan keduanya, jalankan uji pembanding antar-papan (algoritma sama di kedua papan) atau uji silang (tukar algoritma antar papan).
- R > 1 berarti TinyJAMBU-128 lebih lama dari ASCON-AEAD128. Kecepatan dan overhead bukan ukuran keamanan.
- Selisih RTT sebagian berasal dari ukuran paket (nonce dan tag berbeda), bukan hanya algoritma.
- Tiap papan memakai sensor BME280 sendiri: format dan ukuran payload sama, tetapi nilainya tidak identik antar-papan. Sensor ikut berbeda bersama papan.

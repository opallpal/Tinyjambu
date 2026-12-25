@echo off
rem Jalankan pengujian UART untuk DUA papan sekaligus: papan A = ASCON, papan B = TinyJAMBU.
rem Tiap papan punya jendela CMD sendiri dan folder hasil sendiri. Urutan di tiap jendela:
rem   esp32_logger.py (SELFTEST, BENCH, PIPE, CHAN, MEM)  lalu  kat_serial.py
rem
rem Pemakaian : jalankan_dua_papan.bat COM_ASCON COM_TINYJAMBU [jeda_detik] [trials] [ops]
rem Contoh    : jalankan_dua_papan.bat COM15 COM16
rem Uji kecil : jalankan_dua_papan.bat COM15 COM16 30 1 100
rem
rem Papan B dimulai setelah jeda (default 30 detik) supaya pembacaan sensor kedua papan di bus I2C
rem yang sama tidak bertabrakan saat boot dan saat BENCH/CHAN merekam 100 bacaan.
setlocal
cd /d "%~dp0"

if "%~2"=="" (
  echo Pemakaian: jalankan_dua_papan.bat COM_ASCON COM_TINYJAMBU [jeda_detik] [trials] [ops]
  echo Contoh   : jalankan_dua_papan.bat COM15 COM16
  exit /b 1
)

set "PA=%~1"
set "PB=%~2"
set "JEDA=%~3"
if "%JEDA%"=="" set "JEDA=30"
set "TR=%~4"
if "%TR%"=="" set "TR=31"
set "OP=%~5"
if "%OP%"=="" set "OP=1000"

set "OA=results_uart_ascon"
set "OB=results_uart_tinyjambu"
if "%TR%"=="1" set "OA=results_uart_ascon_uji"
if "%TR%"=="1" set "OB=results_uart_tinyjambu_uji"

if exist "%OA%" (
  echo Folder %OA% sudah ada. Ganti namanya atau hapus dulu agar data lama tidak tertimpa.
  exit /b 1
)
if exist "%OB%" (
  echo Folder %OB% sudah ada. Ganti namanya atau hapus dulu agar data lama tidak tertimpa.
  exit /b 1
)

echo Papan A ASCON      : %PA%  -^> %OA%
echo Papan B TinyJAMBU  : %PB%  -^> %OB%
echo Trials %TR% x ops %OP%, jeda mulai papan B %JEDA% detik
echo Tutup Serial Monitor PlatformIO dan aplikasi lain yang memakai kedua port.

start "Papan A - ASCON (%PA%)" cmd /k "python esp32\pc_tools\esp32_logger.py --port %PA% --out %OA% --trials %TR% --ops %OP% --note papan_A_ASCON_dua_papan_bersamaan && python esp32\pc_tools\kat_serial.py --port %PA% --out %OA%"

echo Menunggu %JEDA% detik sebelum memulai papan B ...
timeout /t %JEDA% /nobreak >nul

start "Papan B - TinyJAMBU (%PB%)" cmd /k "python esp32\pc_tools\esp32_logger.py --port %PB% --out %OB% --trials %TR% --ops %OP% --note papan_B_TinyJAMBU_dua_papan_bersamaan && python esp32\pc_tools\kat_serial.py --port %PB% --out %OB%"

echo Kedua jendela sudah berjalan. Setelah keduanya selesai: python cek_bme_dua_papan.py %OA% %OB%
endlocal

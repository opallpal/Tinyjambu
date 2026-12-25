@echo off
rem Upload firmware ke dua papan: papan A = env ascon_only (hanya ASCON), papan B = env tinyjambu_only (hanya TinyJAMBU).
rem Pemakaian: flash_dua_papan.bat COM_ASCON COM_TINYJAMBU
rem Contoh   : flash_dua_papan.bat COM15 COM16
rem Build resmi: PLATFORMIO_BUILD_FLAGS dikosongkan agar flag hanya dari platformio.ini (-O2 untuk kedua env).
setlocal
cd /d "%~dp0"

if "%~2"=="" (
  echo Pemakaian: flash_dua_papan.bat COM_ASCON COM_TINYJAMBU
  exit /b 1
)

set PLATFORMIO_BUILD_FLAGS=

echo === Papan A: ascon_only -^> %~1 ===
pio run -d esp32\firmware -e ascon_only -t upload --upload-port %~1
if errorlevel 1 goto :err

echo === Papan B: tinyjambu_only -^> %~2 ===
pio run -d esp32\firmware -e tinyjambu_only -t upload --upload-port %~2
if errorlevel 1 goto :err

echo Selesai. Cabut dan colok ulang kabel USB atau tekan RST pada kedua papan, lalu jalankan jalankan_dua_papan.bat.
endlocal
goto :eof

:err
echo Upload gagal. Periksa pesan di atas (nomor COM, kabel di port UART/CH343, Serial Monitor masih terbuka).
exit /b 1

@echo off
rem UART resmi, DUA papan + DUA sensor (tiap papan sensornya sendiri), mulai bersamaan.
rem Pemakaian : .\jalankan_2sensor.bat COM_ASCON COM_TINYJAMBU [trials] [ops]
rem Uji kecil : .\jalankan_2sensor.bat COM15 COM16 1 100
rem Resmi     : .\jalankan_2sensor.bat COM15 COM16
setlocal
cd /d "%~dp0"
if "%~2"=="" (
  echo Pemakaian: jalankan_2sensor.bat COM_ASCON COM_TINYJAMBU [trials] [ops]
  exit /b 1
)
set "TR=%~3"
if "%TR%"=="" set "TR=31"
set "OP=%~4"
if "%OP%"=="" set "OP=1000"
set "S=2sensor"
if "%TR%"=="1" set "S=2sensor_uji"
set "OA=results_uart_ascon_%S%"
set "OB=results_uart_tinyjambu_%S%"
if exist "%OA%" ( echo Folder %OA% sudah ada. Ganti namanya dulu. & exit /b 1 )
if exist "%OB%" ( echo Folder %OB% sudah ada. Ganti namanya dulu. & exit /b 1 )
echo Papan A ASCON     : %~1  -^> %OA%
echo Papan B TinyJAMBU : %~2  -^> %OB%
echo Trials %TR% x ops %OP%
start "Papan A - ASCON (%~1)" cmd /k "python esp32\pc_tools\esp32_logger.py --port %~1 --out %OA% --trials %TR% --ops %OP% --note papan_A_ASCON_sensor_sendiri_bersamaan && python esp32\pc_tools\kat_serial.py --port %~1 --out %OA%"
start "Papan B - TinyJAMBU (%~2)" cmd /k "python esp32\pc_tools\esp32_logger.py --port %~2 --out %OB% --trials %TR% --ops %OP% --note papan_B_TinyJAMBU_sensor_sendiri_bersamaan && python esp32\pc_tools\kat_serial.py --port %~2 --out %OB%"

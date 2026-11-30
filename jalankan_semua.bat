@echo off
rem Windows: validasi -> benchmark -> analisis -> buka laporan
cd /d "%~dp0"
python crypto_utils.py || goto :err
python kat_check.py
python run_benchmark.py %* || goto :err
python analyze.py || goto :err
start "" "results\report.html"
goto :eof
:err
echo Terjadi kesalahan. Periksa pesan di atas.
pause

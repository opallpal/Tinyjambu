#!/usr/bin/env bash
# Linux/macOS: validasi -> benchmark -> analisis
set -e
cd "$(dirname "$0")"
python3 crypto_utils.py
python3 kat_check.py || true
python3 run_benchmark.py "$@"
python3 analyze.py
echo "Buka results/report.html di browser."

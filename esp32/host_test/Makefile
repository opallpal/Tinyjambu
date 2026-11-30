# Build di PC (Linux/macOS/WSL; di Windows pakai MSYS2 atau WSL). Hasil waktu = BUKAN data ESP32.
FW      = ../firmware/src
SAN    ?= 0
OPT    ?= -O2
ifeq ($(SAN),1)
SANFLAGS = -fsanitize=address,undefined -fno-sanitize-recover=undefined -g
endif
DEFS    = -DUSE_ASCON -DUSE_TINYJAMBU
CFLAGS  = -std=gnu11  $(OPT) -Wall -Wextra $(DEFS) -I$(FW) $(SANFLAGS)
CXXFLAGS= -std=gnu++17 $(OPT) -Wall -Wextra -DHOST_TEST $(DEFS) -Istubs -I$(FW) $(SANFLAGS)

all: fw_host xcheck

ASCON_SRC = $(FW)/ascon_aead128_wrap.c $(FW)/ascon_aead128/aead.c

fw_host: host_main.cpp $(FW)/main.cpp $(ASCON_SRC) $(FW)/tinyjambu128.c $(wildcard stubs/*.h) $(FW)/aead.h $(FW)/config.h
	$(CC) $(CFLAGS) -c $(FW)/ascon_aead128_wrap.c -o ascon_wrap.o
	$(CC) $(CFLAGS) -c $(FW)/ascon_aead128/aead.c -o ascon_aead.o
	$(CC) $(CFLAGS) -c $(FW)/tinyjambu128.c -o tinyjambu128.o
	$(CXX) $(CXXFLAGS) host_main.cpp $(FW)/main.cpp ascon_wrap.o ascon_aead.o tinyjambu128.o -o $@

xcheck: xcheck.c $(ASCON_SRC) $(FW)/tinyjambu128.c $(FW)/aead.h
	$(CC) $(CFLAGS) xcheck.c $(ASCON_SRC) $(FW)/tinyjambu128.c -o $@

test: all
	python3 crossmatch.py ./xcheck
	printf 'SELFTEST\n' | ./fw_host | grep SELFTEST

clean:
	rm -f fw_host xcheck *.o

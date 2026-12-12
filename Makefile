# Builds the Mac tool and syncs the library into the ESP32-C3 sketch.
CC      ?= cc
CFLAGS  ?= -O3 -march=native -std=c11 -Wall -Wextra -Wno-unused-parameter
LIBSRC  := lib/sha256_sw.c lib/slh_hash.c lib/slh_dsa.c
SKETCH  := esp32/slh_verify_bench
OTA     := esp32/slh_ota_demo

all: build/slh_tool

build/slh_tool: $(LIBSRC) mac/par.c mac/slh_tool.c lib/*.h mac/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $(LIBSRC) mac/par.c mac/slh_tool.c -lpthread

# Copies the library into the sketch's src/ (Arduino compiles only the sketch folder and its src/).
sketch-sync:
	@mkdir -p $(SKETCH)/src $(OTA)/src
	cp lib/sha256_sw.h lib/sha256_sw.c lib/slh_hash.h lib/slh_hash.c lib/slh_dsa.h lib/slh_dsa.c $(SKETCH)/src/
	cp lib/sha256_sw.h lib/sha256_sw.c lib/slh_hash.h lib/slh_hash.c lib/slh_dsa.h lib/slh_dsa.c $(OTA)/src/

# Host tool of the OTA demo (keys, public-key header, signed packages).
build/ota_sign: tools/ota_sign.c $(LIBSRC) lib/*.h esp32/slh_ota_demo/fw_tag.h
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ tools/ota_sign.c $(LIBSRC)

clean:
	rm -rf build

.PHONY: all clean sketch-sync

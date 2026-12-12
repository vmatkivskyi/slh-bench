#!/bin/sh
# Scenario run of the post-quantum OTA demo (README, "Post-quantum signed OTA demo").
# Builds four images, signs and corrupts packages, flashes v1 (key A) over USB with the whole flash erased
# (so that the anti-rollback counter in NVS starts empty), then sends 14 packages and checks each result.
#
# Usage, from the repository root:  sh tools/ota_demo_run.sh <work_dir> [<port>]
#   Without a port it only builds the images and packages (no board needed).
# Needs: keys/a.sk, keys/b.sk (make build/ota_sign; ./build/ota_sign keygen keys a; ... keys b;
#        ./build/ota_sign pkheader esp32/slh_ota_demo/ota_keys.h keys/a.pk keys/b.pk).
set -e
W=$1
PORT=$2
FQBN=esp32:esp32:esp32c3:CDCOnBoot=cdc
SK=esp32/slh_ota_demo
mkdir -p "$W"
make -s build/ota_sign sketch-sync

build() { # name version key
  arduino-cli compile --fqbn $FQBN --build-property compiler.optimization_flags=-O2 \
    --build-property "compiler.cpp.extra_flags=-DFW_VERSION=$2 -DOTA_KEY=$3" \
    --build-path "$W/build-$1" $SK > "$W/build-$1.txt" 2>&1 || { echo "BUILD FAIL $1"; exit 1; }
  cp "$W/build-$1/slh_ota_demo.ino.bin" "$W/$1.bin"
  echo "built $1: $(grep -o 'Sketch uses [0-9]* bytes' "$W/build-$1.txt")"
}
build v1a 1 1
build v2a 2 1
build v3b 3 2
build v4b 4 2

S=./build/ota_sign
$S sign keys/a.sk 2 "$W/v2a.bin" "$W/p_v2_signA.pkg"
$S sign keys/a.sk 3 "$W/v3b.bin" "$W/p_v3_signA.pkg"
$S sign keys/b.sk 3 "$W/v3b.bin" "$W/p_v3_signB.pkg"
$S sign keys/a.sk 3 "$W/v2a.bin" "$W/p_v2img_as_v3_signA.pkg" --allow-version-mismatch
$S sign keys/a.sk 1 "$W/v1a.bin" "$W/p_v1_signA.pkg"
$S sign keys/a.sk 4 "$W/v4b.bin" "$W/p_v4_signA.pkg"
$S sign keys/b.sk 4 "$W/v4b.bin" "$W/p_v4_signB.pkg"
python3 -I - "$W" <<'EOF'
import sys, struct
w = sys.argv[1]
def rd(n): return bytearray(open(f"{w}/{n}", "rb").read())
def wr(n, b): open(f"{w}/{n}", "wb").write(bytes(b))
p = rd("p_v3_signA.pkg"); p[len(p) // 2] ^= 0x01; wr("x_v3_image_byte_flipped.pkg", p)
p = rd("p_v3_signA.pkg"); p[20 + 4000] ^= 0x01; wr("x_v3_sig_byte_flipped.pkg", p)
# signature and version of one image, body of another (lengths fixed up so only the signature can catch it)
a = rd("p_v2img_as_v3_signA.pkg"); b = rd("p_v3_signA.pkg")
img = b[20 + 7856:]
x = a[:20 + 7856] + img; x[12:16] = struct.pack(">I", len(img)); wr("x_sig_of_other_image.pkg", x)
p = rd("p_v3_signA.pkg"); p[0:8] = b"SLHOTA02"; wr("x_bad_magic.pkg", p)
p = rd("p_v3_signA.pkg"); wr("x_truncated.pkg", p[:-100])
p = rd("p_v3_signA.pkg"); p[16:20] = struct.pack(">I", 3856); wr("x_sig_len_128_24.pkg", p)
print("corrupted packages written")
EOF
[ -n "$PORT" ] || { echo "PREPARED (no port given)"; exit 0; }

arduino-cli upload -p "$PORT" --fqbn "$FQBN,EraseFlash=all" --input-dir "$W/build-v1a" > "$W/upload-v1a.txt" 2>&1 \
  || { echo "UPLOAD FAIL"; exit 1; }
sleep 3
fails=0
step() { # package expectation
  echo "=== $1 (expect $2)"
  python3 -I tools/ota_send.py "$PORT" "$W/$1" --expect "$2" || fails=$((fails + 1))
}
# running v1, key A
step p_v2_signA.pkg accepted                 # -> v2, key A
step x_v3_image_byte_flipped.pkg denied:signature
step x_v3_sig_byte_flipped.pkg denied:signature
step p_v3_signB.pkg denied:signature          # key B not trusted yet
step x_sig_of_other_image.pkg denied:signature
step p_v2img_as_v3_signA.pkg denied:version_mismatch  # valid signature, but the image is v2 labelled as v3
step p_v1_signA.pkg denied:rollback           # valid signature, older version
step p_v2_signA.pkg denied:rollback           # same version again
step x_bad_magic.pkg denied:bad_magic
step x_truncated.pkg denied:bad_length
step x_sig_len_128_24.pkg denied:sig_len_mismatch
step p_v3_signA.pkg accepted                 # rotation: v3 trusts key B, signed with key A
step p_v4_signA.pkg denied:signature          # old key no longer trusted
step p_v4_signB.pkg accepted                 # -> v4, key B
echo "SUMMARY steps=14 failures=$fails"

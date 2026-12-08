// Microbenchmark: how many ESP32-C3 cycles ONE SHA-256 compression costs along different paths.
// Question: are the 3350 cycles per compression in slh_verify_bench the hardware or the driver?
// Call pattern as for F in SLH-DSA (n = 16): the state after the PK.seed||0 block is precomputed, then
// one block ADRSc(22) || in(16) || padding = exactly one compression per call.
//   sw_compress   — only the compression function of the portable SHA-256 (no padding, no copies)
//   sw_thash      — state copy + update + final, as in the library ("sw" backend)
//   mbedtls_thash — mbedtls_sha256_clone + update + finish, as in the library ("hw-mbedtls" backend)
//   mbedtls_bulk  — one mbedtls_sha256 call over 16 KB: the cost of a compression without per-call overhead
//   hw_direct     — peripheral acquired ONCE; per call: write state, esp_sha_block, read state
// Every hardware result is checked against the software one. RESULT lines are meant for grep.

#include <Arduino.h>
#include "esp_cpu.h"
#include "mbedtls/sha256.h"
#include "sha/sha_core.h"
#include "src/sha256_sw.h"

#define ITERS 2000
#define BULK_BYTES 16384

static uint8_t g_bulk[BULK_BYTES];
static int g_fail = 0;

static void report(const char *path, uint32_t cycles, uint32_t compressions, const char *note) {
  Serial.printf("RESULT path=%s cycles_per_compression=%.1f total_cycles=%lu compressions=%lu %s\n", path,
                (double)cycles / compressions, (unsigned long)cycles, (unsigned long)compressions, note);
}

static void hex16(const char *lab, const uint8_t *b) {
  Serial.printf("%s=", lab);
  for (int i = 0; i < 16; i++) Serial.printf("%02x", b[i]);
  Serial.printf("\n");
}

static void run_all() {
  g_fail = 0;
  Serial.printf("SHA-256 overhead benchmark on %s rev %u, cpu_mhz=%lu, iters=%d\n", ESP.getChipModel(),
                (unsigned)ESP.getChipRevision(), (unsigned long)getCpuFrequencyMhz(), ITERS);

  uint8_t seedblk[64] = {0}, tail[38], blk2[64], ref[32], out[32];
  for (int i = 0; i < 16; i++) seedblk[i] = (uint8_t)(0xa0 + i);  // PK.seed || toByte(0, 48)
  for (int i = 0; i < 38; i++) tail[i] = (uint8_t)(3 * i + 1);    // ADRSc(22) || in(16)
  // Full second block with padding: 102 message bytes = 816 bits
  memset(blk2, 0, sizeof blk2);
  memcpy(blk2, tail, 38);
  blk2[38] = 0x80;
  blk2[62] = (uint8_t)(816 >> 8);
  blk2[63] = (uint8_t)(816 & 0xff);

  // Reference (software)
  sha256_sw_ctx seeded, h;
  sha256_sw_init(&seeded);
  sha256_sw_update(&seeded, seedblk, 64);
  h = seeded;
  sha256_sw_update(&h, tail, 38);
  sha256_sw_final(&h, ref);
  hex16("reference_thash", ref);

  // 1. sw_compress
  {
    uint32_t st[8];
    memcpy(st, seeded.state, sizeof st);
    uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < ITERS; i++) sha256_sw_compress(st, blk2);
    uint32_t c1 = esp_cpu_get_cycle_count();
    report("sw_compress", c1 - c0, ITERS, "note=compression_function_only");
  }
  // 2. sw_thash
  {
    uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < ITERS; i++) {
      h = seeded;
      sha256_sw_update(&h, tail, 38);
      sha256_sw_final(&h, out);
    }
    uint32_t c1 = esp_cpu_get_cycle_count();
    int ok = memcmp(out, ref, 32) == 0;
    g_fail += !ok;
    report("sw_thash", c1 - c0, ITERS, ok ? "check=PASS" : "check=FAIL");
  }
  // 3. mbedtls_thash
  {
    mbedtls_sha256_context ms, mh;
    mbedtls_sha256_init(&ms);
    mbedtls_sha256_starts(&ms, 0);
    mbedtls_sha256_update(&ms, seedblk, 64);
    uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < ITERS; i++) {
      mbedtls_sha256_init(&mh);
      mbedtls_sha256_clone(&mh, &ms);
      mbedtls_sha256_update(&mh, tail, 38);
      mbedtls_sha256_finish(&mh, out);
      mbedtls_sha256_free(&mh);
    }
    uint32_t c1 = esp_cpu_get_cycle_count();
    mbedtls_sha256_free(&ms);
    int ok = memcmp(out, ref, 32) == 0;
    g_fail += !ok;
    report("mbedtls_thash", c1 - c0, ITERS, ok ? "check=PASS" : "check=FAIL");
  }
  // 4. mbedtls_bulk
  {
    for (int i = 0; i < BULK_BYTES; i++) g_bulk[i] = (uint8_t)(i * 7);
    uint8_t d_hw[32], d_sw[32];
    uint32_t c0 = esp_cpu_get_cycle_count();
    mbedtls_sha256(g_bulk, BULK_BYTES, d_hw, 0);
    uint32_t c1 = esp_cpu_get_cycle_count();
    sha256_sw_init(&h);
    sha256_sw_update(&h, g_bulk, BULK_BYTES);
    sha256_sw_final(&h, d_sw);
    int ok = memcmp(d_hw, d_sw, 32) == 0;
    g_fail += !ok;
    report("mbedtls_bulk", c1 - c0, BULK_BYTES / 64 + 1, ok ? "check=PASS note=one_call_16KiB" : "check=FAIL");
  }
  // 5. hw_direct: acquire once, then state + block + state
  {
    uint8_t mid[32];
    esp_sha_acquire_hardware();
    esp_sha_set_mode(SHA2_256);
    esp_sha_block(SHA2_256, seedblk, true);
    esp_sha_read_digest_state(SHA2_256, mid);  // intermediate state in the hardware's format
    uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < ITERS; i++) {
      esp_sha_write_digest_state(SHA2_256, mid);
      esp_sha_block(SHA2_256, blk2, false);
      esp_sha_read_digest_state(SHA2_256, out);
    }
    uint32_t c1 = esp_cpu_get_cycle_count();
    esp_sha_release_hardware();
    int ok = memcmp(out, ref, 32) == 0;
    g_fail += !ok;
    if (!ok) hex16("hw_direct_got", out);
    report("hw_direct", c1 - c0, ITERS, ok ? "check=PASS note=acquired_once" : "check=FAIL");
  }
  Serial.printf("SUMMARY failures=%d %s\n", g_fail, g_fail ? "SOME CHECKS FAILED" : "ALL CHECKS PASSED");
  Serial.println("Send any character to run again.");
}

void setup() {
  Serial.begin(115200);
  uint32_t t0 = millis();
  while (!Serial && millis() - t0 < 5000) delay(10);
  delay(1500);
  setCpuFrequencyMhz(160);
  run_all();
}

void loop() {
  if (Serial.available()) {
    while (Serial.available()) Serial.read();
    run_all();
  }
  delay(50);
}

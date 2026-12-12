// Post-quantum signed OTA demo on the ESP32-C3 (README, "Post-quantum signed OTA demo").
//
// The board receives a package over USB serial (tools/ota_send.py), writes the image into the inactive OTA
// partition and switches the boot partition only if all checks pass, in this order:
//   1. package framing (magic, lengths; the signature length must be that of the trusted key's set)
//   2. the image is written with esp_ota_write, then read back from flash: SHA-256 and the version tag (fw_tag.h)
//      are taken from what is in flash, i.e. from the bytes that would boot, not from the serial stream
//   3. SLH-DSA-SHA2-128s signature over version || SHA-256(image), context "slh-ota-demo-v1-sha256",
//      with the public key compiled into this firmware (the parameter set comes from that key only)
//   4. the image's own version tag must equal the signed version
//   5. anti-rollback: version must be greater than the largest version accepted so far (NVS) and than our own
//   6. image validity (esp_ota_end), then esp_ota_set_boot_partition, NVS, reboot.
// A rejected package leaves the running firmware and the boot partition as they were, and the first sector of the
// written partition is erased so that no unapproved image is left bootable there.
//
// Build flags: -DFW_VERSION=<n> (version of this image, default 1), -DOTA_KEY=2 to trust key B instead of key A
// (key rotation: an image built with key B, signed with key A, moves the device to key B).

#include <Arduino.h>
#include <Preferences.h>
#include "esp_cpu.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "mbedtls/sha256.h"
#include "src/slh_dsa.h"
#include "ota_keys.h"
#include "fw_tag.h"
#include "ota_attempt.h"

#ifndef FW_VERSION
#define FW_VERSION 1
#endif
#ifndef OTA_KEY
#define OTA_KEY 1
#endif
#if OTA_KEY == 2
#define OTA_PK ota_pk_b
#define OTA_KEY_NAME "B"
#else
#define OTA_PK ota_pk_a
#define OTA_KEY_NAME "A"
#endif

#define BE32(v) {(uint8_t)((uint32_t)(v) >> 24), (uint8_t)((uint32_t)(v) >> 16), (uint8_t)((uint32_t)(v) >> 8), (uint8_t)(v)}
// The one copy of the magic in this image (see fw_tag.h). `used` keeps it even though only its address is taken.
__attribute__((used)) static const fw_tag kFwTag = {FW_TAG_MAGIC, BE32(FW_VERSION), BE32(~(uint32_t)FW_VERSION)};

static const char kCtx[] = "slh-ota-demo-v1-sha256";
static const size_t kHdr = 20;
static const size_t kChunk = 4096;

static uint32_t get32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t max_version() {
  Preferences pr;
  pr.begin("slhota", true);
  uint32_t v = pr.getUInt("maxver", 0);
  pr.end();
  return v > FW_VERSION ? v : FW_VERSION;
}

static void print_ready() {
  const esp_partition_t *run = esp_ota_get_running_partition();
  Serial.printf("READY fw_version=%u key=%s set=%s max_version=%u partition=%s\n", (unsigned)FW_VERSION,
                OTA_KEY_NAME, OTA_KEY_SET, (unsigned)max_version(), run ? run->label : "?");
}

// Reads exactly n bytes from Serial (USB CDC), with a timeout per call.
static bool read_exact(uint8_t *buf, size_t n, uint32_t timeout_ms = 5000) {
  size_t got = 0;
  uint32_t t0 = millis();
  while (got < n) {
    int a = Serial.available();
    if (a > 0) {
      got += Serial.readBytes(buf + got, min((size_t)a, n - got));
      t0 = millis();
    } else if (millis() - t0 > timeout_ms) {
      return false;
    } else {
      delay(1);
    }
  }
  return true;
}

static void deny(Attempt &a, const char *reason) {
  if (a.ota_open) esp_ota_abort(a.ota);
  // Leave no complete image behind in the inactive partition: without its first sector it cannot boot.
  if (a.written && a.part) esp_partition_erase_range(a.part, 0, 4096);
  free(a.sig);
  free(a.buf);
  Serial.printf("RESULT ota=denied reason=%s\n", reason);
  // Drop the rest of the package the host may still be sending, so that it is not read as commands.
  uint32_t quiet = millis();
  while (millis() - quiet < 300) {
    if (Serial.available()) {
      Serial.read();
      quiet = millis();
    } else {
      delay(1);
    }
  }
  print_ready();
}

// Protocol: host "OTA <total>\n" -> board "GO"; host sends the package in chunks of 4096 bytes, the board
// answers "ACK <bytes so far>" after each; at the end the board prints one RESULT line.
static void receive(size_t total) {
  Attempt a;
  const slh_params *p = slh_params_get(OTA_KEY_SET);
  Serial.println("GO");
  if (total < kHdr) return deny(a, "bad_length");
  uint8_t hdr[kHdr];
  if (!read_exact(hdr, kHdr)) return deny(a, "timeout");
  uint32_t version = get32(hdr + 8), img_len = get32(hdr + 12), sig_len = get32(hdr + 16);
  if (memcmp(hdr, "SLHOTA01", 8) != 0) return deny(a, "bad_magic");
  if (sig_len != p->sig_bytes) return deny(a, "sig_len_mismatch");
  // Subtraction after the bound check, so that no sum can wrap around on this 32-bit target.
  if (total < kHdr + (size_t)sig_len || img_len == 0 || total - kHdr - sig_len != img_len) return deny(a, "bad_length");
  a.part = esp_ota_get_next_update_partition(NULL);
  if (!a.part || img_len > a.part->size) return deny(a, "bad_length");
  a.sig = (uint8_t *)malloc(sig_len);
  a.buf = (uint8_t *)malloc(kChunk);
  if (!a.sig || !a.buf) return deny(a, "no_memory");
  size_t done = kHdr;
  // The signature travels first, in whole or partial chunks, like the image.
  size_t s = 0;
  while (s < sig_len) {
    size_t n = min(kChunk - (done % kChunk), (size_t)(sig_len - s));
    if (!read_exact(a.sig + s, n)) return deny(a, "timeout");
    s += n; done += n;
    if (done % kChunk == 0) Serial.printf("ACK %u\n", (unsigned)done);
  }
  if (esp_ota_begin(a.part, img_len, &a.ota) != ESP_OK) return deny(a, "ota_begin");
  a.ota_open = true;
  size_t w = 0;
  while (w < img_len) {
    size_t n = min(kChunk - (done % kChunk), (size_t)(img_len - w));
    if (!read_exact(a.buf, n)) return deny(a, "timeout");
    a.written = true;
    if (esp_ota_write(a.ota, a.buf, n) != ESP_OK) return deny(a, "flash_write");
    w += n; done += n;
    if (done % kChunk == 0 || done == total) Serial.printf("ACK %u\n", (unsigned)done);
  }

  // Everything below is decided on what is in flash now.
  uint32_t r0 = esp_cpu_get_cycle_count();
  mbedtls_sha256_context h;
  mbedtls_sha256_init(&h);
  mbedtls_sha256_starts(&h, 0);
  fw_tag_scan ts;
  const fw_tag *own = &kFwTag;
  asm volatile("" : "+r"(own));  // the compiler must read the magic from the tag, not fold its bytes into code
  fw_tag_scan_init(&ts, own->magic);
  bool read_ok = true;
  for (size_t off = 0; off < img_len; off += kChunk) {
    size_t n = min(kChunk, (size_t)(img_len - off));
    if (esp_partition_read(a.part, off, a.buf, n) != ESP_OK) { read_ok = false; break; }
    mbedtls_sha256_update(&h, a.buf, n);
    fw_tag_scan_feed(&ts, a.buf, n);
  }
  uint8_t M[36];
  M[0] = version >> 24; M[1] = version >> 16; M[2] = version >> 8; M[3] = (uint8_t)version;
  mbedtls_sha256_finish(&h, M + 4);
  mbedtls_sha256_free(&h);
  uint32_t r1 = esp_cpu_get_cycle_count();
  if (!read_ok) return deny(a, "flash_read");

  uint8_t pk[32];
  memcpy(pk, OTA_PK, sizeof pk);
  slh_ctx c;
  slh_ctx_setup(&c, p, &slh_hash_hwll1b);
  uint32_t c0 = esp_cpu_get_cycle_count();
  slh_hash_hwdirect_begin();
  int ok = slh_verify(&c, M, sizeof M, (const uint8_t *)kCtx, sizeof kCtx - 1, a.sig, sig_len, pk);
  slh_hash_hwdirect_end();
  uint32_t c1 = esp_cpu_get_cycle_count();
  Serial.printf("VERIFY signature=%s version=%u image_bytes=%u tag_count=%u tag_version=%u readback_ms=%.2f "
                "verify_ms=%.2f compressions=%llu\n",
                ok == 1 ? "valid" : "invalid", (unsigned)version, (unsigned)img_len, ts.count,
                (unsigned)ts.version, (r1 - r0) / (double)getCpuFrequencyMhz() / 1000.0,
                (c1 - c0) / (double)getCpuFrequencyMhz() / 1000.0, (unsigned long long)c.st.blocks);
  if (ok != 1) return deny(a, "signature");
  if (ts.count != 1 || !ts.complement_ok) return deny(a, "no_version_tag");
  if (ts.version != version) return deny(a, "version_mismatch");
  if (version <= max_version()) return deny(a, "rollback");
  a.ota_open = false;  // esp_ota_end releases the handle whether it succeeds or not
  esp_err_t e = esp_ota_end(a.ota);
  if (e != ESP_OK) {
    Serial.printf("UPDATE error=%s\n", esp_err_to_name(e));
    return deny(a, "image_invalid");
  }
  if (esp_ota_set_boot_partition(a.part) != ESP_OK) return deny(a, "set_boot");
  // Boot partition first, then NVS: a power cut in between boots the new image, whose own FW_VERSION already
  // keeps older images out (max_version takes the larger of NVS and FW_VERSION).
  Preferences pr;
  pr.begin("slhota", false);
  pr.putUInt("maxver", version);
  pr.end();
  free(a.sig);
  free(a.buf);
  Serial.printf("RESULT ota=accepted version=%u\n", (unsigned)version);
  Serial.println("REBOOT");
  Serial.flush();
  delay(200);
  ESP.restart();
}

void setup() {
  // HWCDC drops bytes once its RX queue (256 B by default) is full, with no flow control towards the host;
  // the host sends up to one chunk before waiting for an ACK, so the queue must hold a whole chunk.
  Serial.setRxBufferSize(2 * kChunk);
  Serial.begin(115200);
  uint32_t t0 = millis();
  while (!Serial && millis() - t0 < 5000) delay(10);
  delay(500);
  setCpuFrequencyMhz(160);
  print_ready();
}

void loop() {
  static char line[48];
  static size_t n = 0;
  while (Serial.available()) {
    char ch = (char)Serial.read();
    if (ch == '\r') continue;
    if (ch != '\n') {
      if (n < sizeof line - 1) line[n++] = ch;
      continue;
    }
    line[n] = 0;
    n = 0;
    if (!strncmp(line, "OTA ", 4)) {
      receive((size_t)strtoul(line + 4, NULL, 10));
    } else if (!strcmp(line, "STATUS")) {
      print_ready();
    }
  }
  delay(5);
}

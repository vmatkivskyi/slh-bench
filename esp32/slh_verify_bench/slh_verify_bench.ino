// SLH-DSA signature verification benchmark on the ESP32-C3 (RISC-V, 160 MHz).
// Sets: SLH-DSA-SHA2-128s, -128f (FIPS 205) and -128-24 (NIST SP 800-230 ipd).
// For each set: a valid signature + three negative cases; each is verified BENCH_ITERS times
// with five SHA-256 backends: hardware through mbedtls ("hw-mbedtls"), hardware driven directly with the
// peripheral acquired once per verification ("hw-direct"), the same plus the one-block path for F/H/PRF
// ("hw-direct-1b"), the same through the inline hal/sha_ll.h register helpers ("hw-ll-1b"), that plus partial
// block writes in WOTS+ chains and 4-word reads ("hw-ll-2"), software ("sw") and software with the one-block
// path ("sw-1b"). Built with -DSLH_HW_CROSSCHECK, every hw-ll-2 one-block result is also checked in software.
// Data (keys/messages/signatures) generated and verified on the Mac: bench_vectors.h.
// RESULT lines on Serial are meant for grep.

#include <Arduino.h>
#include "esp_cpu.h"
#include "esp_timer.h"
#include "esp_idf_version.h"
#include "src/slh_dsa.h"
#include "bench_vectors.h"
#ifdef SLH_LENGTH_CHECK
// Check build: only the multi-block hash path at other message and context lengths (tools/gen_lengths.c).
#include "length_vectors.h"
#endif

#ifndef BENCH_ITERS
#define BENCH_ITERS 10
#endif

struct BenchSet {
  const char *name;
  const uint8_t *pk, *pk_other, *msg, *sig;
  size_t msg_len, sig_len;
  uint32_t mac_blocks;
};

static const BenchSet kSets[] = {
  {"128s", s128s_pk, s128s_pk_other, s128s_msg, s128s_sig, sizeof(s128s_msg), sizeof(s128s_sig), s128s_mac_blocks},
  {"128f", s128f_pk, s128f_pk_other, s128f_msg, s128f_sig, sizeof(s128f_msg), sizeof(s128f_sig), s128f_mac_blocks},
  {"128-24", s128_24_pk, s128_24_pk_other, s128_24_msg, s128_24_sig, sizeof(s128_24_msg), sizeof(s128_24_sig),
   s128_24_mac_blocks},
};

#ifdef SLH_LL_DECOMP
// Diagnostic build: the steps between hw-ll-1b and hw-ll-2, and sw-1b through the chain-continuation code path.
static const slh_hash_backend *kBackends[] = {&slh_hash_hwll1b, &slh_hash_hwllr4, &slh_hash_hwllc16,
                                              &slh_hash_hwll2,  &slh_hash_sw1b,   &slh_hash_sw1bc};
#else
static const slh_hash_backend *kBackends[] = {&slh_hash_mbedtls, &slh_hash_hwdirect, &slh_hash_hwdirect1b,
                                              &slh_hash_hwll1b, &slh_hash_hwll2, &slh_hash_hwll3, &slh_hash_sw,
                                              &slh_hash_sw1b};
#endif

// hw-direct needs the hardware SHA held for the whole slh_verify call (acquiring it is inside the measured time).
static int verify_timed(const slh_hash_backend *hb, slh_ctx *c, const uint8_t *msg, size_t mlen, const uint8_t *sig,
                        size_t slen, const uint8_t *pk) {
  int hwd = (hb == &slh_hash_hwdirect || hb == &slh_hash_hwdirect1b || hb == &slh_hash_hwll1b || hb == &slh_hash_hwll2 ||
             hb == &slh_hash_hwll3);
#ifdef SLH_LL_DECOMP
  hwd = hwd || hb == &slh_hash_hwllr4 || hb == &slh_hash_hwllc16;
#endif
  if (hwd) slh_hash_hwdirect_begin();
  int r = slh_verify(c, msg, mlen, NULL, 0, sig, slen, pk);
  if (hwd) slh_hash_hwdirect_end();
  return r;
}

static int g_failures = 0;
static int g_checks = 0;

#ifdef SLH_LENGTH_CHECK
static int verify_ctx(const slh_hash_backend *hb, const slh_params *p, const uint8_t *msg, size_t mlen,
                      const uint8_t *ctx, size_t clen, const uint8_t *sig, const uint8_t *pk, slh_stats *st) {
  int hwd = (hb == &slh_hash_hwdirect || hb == &slh_hash_hwdirect1b || hb == &slh_hash_hwll1b || hb == &slh_hash_hwll2 ||
             hb == &slh_hash_hwll3);
  slh_ctx c;
  slh_ctx_setup(&c, p, hb);
  if (hwd) slh_hash_hwdirect_begin();
  int r = slh_verify(&c, msg, mlen, ctx, clen, sig, p->sig_bytes, pk);
  if (hwd) slh_hash_hwdirect_end();
  if (st) *st = c.st;
  return r;
}

// Each case and backend: the valid signature (result and compression count against the Mac), then a flipped
// last context byte and a flipped last message byte, which must be rejected.
static void run_lengths() {
  const slh_params *p = slh_params_get("128s");
  uint8_t pk[32];
  memcpy(pk, len_pk, sizeof pk);
  uint8_t *sig = (uint8_t *)malloc(p->sig_bytes);
  uint8_t *msg = (uint8_t *)malloc(4096);
  uint8_t ctx[255];
  if (!sig || !msg) {
    Serial.printf("ERROR out of memory\n");
    g_failures++;
    free(sig); free(msg);
    return;
  }
  int i = 0;
  for (const LenCase &k : kLenCases) {
    memcpy(sig, k.sig, p->sig_bytes);
    memcpy(msg, k.msg, k.msg_len);
    memcpy(ctx, k.ctx, k.ctx_len);
    for (const slh_hash_backend *hb : kBackends) {
      slh_stats st;
      uint32_t c0 = esp_cpu_get_cycle_count();
      int ok = verify_ctx(hb, p, msg, k.msg_len, ctx, k.ctx_len, sig, pk, &st);
      uint32_t c1 = esp_cpu_get_cycle_count();
      int bad_ctx = -1, bad_msg = -1;
      if (k.ctx_len) {
        ctx[k.ctx_len - 1] ^= 1;
        bad_ctx = verify_ctx(hb, p, msg, k.msg_len, ctx, k.ctx_len, sig, pk, NULL);
        ctx[k.ctx_len - 1] ^= 1;
      }
      if (k.msg_len) {
        msg[k.msg_len - 1] ^= 1;
        bad_msg = verify_ctx(hb, p, msg, k.msg_len, ctx, k.ctx_len, sig, pk, NULL);
        msg[k.msg_len - 1] ^= 1;
      }
      int blocks_ok = st.blocks == k.mac_blocks;
      int pass = ok == 1 && bad_ctx != 1 && bad_msg != 1 && blocks_ok;
      g_checks++;
      if (!pass) g_failures++;
      Serial.printf("LENGTH case=%d ctx_len=%u msg_len=%u hmsg_inner_len=%u backend=%s valid=%s ctx_flipped=%s "
                    "msg_flipped=%s blocks=%llu blocks_vs_mac=%s cycles=%lu status=%s\n",
                    i, (unsigned)k.ctx_len, (unsigned)k.msg_len, (unsigned)(50 + k.ctx_len + k.msg_len), hb->name,
                    ok == 1 ? "accepted" : "REJECTED",
                    bad_ctx < 0 ? "n/a" : (bad_ctx ? "ACCEPTED" : "rejected"),
                    bad_msg < 0 ? "n/a" : (bad_msg ? "ACCEPTED" : "rejected"), (unsigned long long)st.blocks,
                    blocks_ok ? "match" : "MISMATCH", (unsigned long)(c1 - c0), pass ? "PASS" : "FAIL");
      delay(1);
    }
    i++;
  }
  free(sig); free(msg);
}
#endif

static const char *opt_level() {
#if defined(__OPTIMIZE_SIZE__)
  return "Os";
#elif defined(__OPTIMIZE__)
  return "O2+";
#else
  return "O0";
#endif
}

// Verifies one case BENCH_ITERS times. The data is already in RAM.
static void run_case(const slh_params *p, const slh_hash_backend *hb, const char *set, const char *cname,
                     const uint8_t *pk, const uint8_t *msg, size_t mlen, const uint8_t *sig, size_t slen,
                     int expect, uint32_t expect_blocks) {
  slh_ctx c;
  // warm-up + reference result + hash counters
  slh_ctx_setup(&c, p, hb);
  int r = verify_timed(hb, &c, msg, mlen, sig, slen, pk);
  slh_stats st = c.st;
  delay(1);

  uint64_t cyc_sum = 0;
  int64_t us_sum = 0;
  uint32_t cyc_min = UINT32_MAX, cyc_max = 0;
  int consistent = 1;
  for (int i = 0; i < BENCH_ITERS; i++) {
    slh_ctx_setup(&c, p, hb);
    uint32_t c0 = esp_cpu_get_cycle_count();
    int64_t t0 = esp_timer_get_time();
    int rr = verify_timed(hb, &c, msg, mlen, sig, slen, pk);
    uint32_t c1 = esp_cpu_get_cycle_count();
    int64_t t1 = esp_timer_get_time();
    uint32_t dc = c1 - c0;  // 32-bit counter: correct for intervals < 2^32 cycles (~26.8 s at 160 MHz)
    cyc_sum += dc;
    us_sum += (t1 - t0);
    if (dc < cyc_min) cyc_min = dc;
    if (dc > cyc_max) cyc_max = dc;
    if (rr != r) consistent = 0;
    delay(1);  // let the idle task run (task watchdog 5 s)
  }
  // For the built-in valid vector the compression count is known from the Mac: a mismatch means the board computes something else.
  // (The count depends on the signature, so it is the reference for this vector, not a constant of the set.)
  int blocks_ok = (expect_blocks == 0) || (st.blocks == expect_blocks);
  int ok = (r == expect) && consistent && blocks_ok;
  g_checks++;
  if (!ok) g_failures++;
  double avg_cyc = (double)cyc_sum / BENCH_ITERS;
  double avg_us = (double)us_sum / BENCH_ITERS;
  Serial.printf(
      "RESULT set=%s case=%s backend=%s result=%s expected=%s status=%s iters=%d avg_cycles=%.0f min_cycles=%lu "
      "max_cycles=%lu avg_us=%.1f avg_ms=%.3f cycles_per_us=%.1f cpu_mhz=%lu sha256_calls=%llu sha256_blocks=%llu "
      "blocks_vs_mac=%s",
      set, cname, hb->name, r ? "valid" : "invalid", expect ? "valid" : "invalid", ok ? "PASS" : "FAIL",
      BENCH_ITERS, avg_cyc, (unsigned long)cyc_min, (unsigned long)cyc_max, avg_us, avg_us / 1000.0,
      avg_us > 0 ? avg_cyc / avg_us : 0.0, (unsigned long)getCpuFrequencyMhz(), (unsigned long long)st.sha_calls,
      (unsigned long long)st.blocks, expect_blocks == 0 ? "n/a" : (blocks_ok ? "match" : "MISMATCH"));
#ifdef SLH_LL_DECOMP
  Serial.printf(" one_block_calls=%llu cont_calls=%llu", (unsigned long long)st.ob, (unsigned long long)st.ob_cont);
#endif
  Serial.printf("\n");
}

// Stack use of one verification: run it in a fresh task with a known stack and read the high-water mark
// (ESP-IDF reports it in bytes). The slh_ctx lives on that stack too, as it would in a caller.
#define STACK_TASK_BYTES 16384
struct StackJob {
  const slh_params *p;
  const slh_hash_backend *hb;
  const uint8_t *pk, *msg, *sig;
  size_t mlen, slen;
  int result;
  UBaseType_t free_min;
  TaskHandle_t waiter;
};
static void stack_task(void *arg) {
  StackJob *j = (StackJob *)arg;
  slh_ctx c;
  slh_ctx_setup(&c, j->p, j->hb);
  j->result = verify_timed(j->hb, &c, j->msg, j->mlen, j->sig, j->slen, j->pk);
  j->free_min = uxTaskGetStackHighWaterMark(NULL);
  xTaskNotifyGive(j->waiter);
  vTaskDelete(NULL);
}
static void measure_stack(const slh_params *p, const slh_hash_backend *hb, const char *set, const uint8_t *pk,
                          const uint8_t *msg, size_t mlen, const uint8_t *sig, size_t slen) {
  StackJob j = {p, hb, pk, msg, sig, mlen, slen, -1, 0, xTaskGetCurrentTaskHandle()};
  if (xTaskCreate(stack_task, "slhstack", STACK_TASK_BYTES, &j, uxTaskPriorityGet(NULL), NULL) != pdPASS) {
    Serial.printf("ERROR could not create the stack task\n");
    g_failures++;
    return;
  }
  ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
  int ok = (j.result == 1);
  g_checks++;
  if (!ok) g_failures++;
  Serial.printf("STACK set=%s backend=%s result=%s status=%s task_stack_bytes=%d stack_used_bytes=%lu\n", set,
                hb->name, j.result == 1 ? "valid" : "invalid", ok ? "PASS" : "FAIL", STACK_TASK_BYTES,
                (unsigned long)(STACK_TASK_BYTES - j.free_min));
}

static void run_all() {
  g_failures = 0;
  g_checks = 0;
  Serial.printf("SLH-DSA verify benchmark on %s rev %u, cpu_mhz=%lu, idf=%s, opt=%s, iters=%d, free_heap=%lu\n",
                ESP.getChipModel(), (unsigned)ESP.getChipRevision(), (unsigned long)getCpuFrequencyMhz(),
                esp_get_idf_version(), opt_level(), BENCH_ITERS, (unsigned long)ESP.getFreeHeap());
#ifdef SLH_LENGTH_CHECK
  run_lengths();
#else
  for (const BenchSet &s : kSets) {
    const slh_params *p = slh_params_get(s.name);
    if (!p) {
      Serial.printf("ERROR unknown parameter set %s\n", s.name);
      g_failures++;
      continue;
    }
    if (p->sig_bytes != s.sig_len) {
      Serial.printf("ERROR %s: embedded signature is %u bytes, parameter set expects %lu\n", p->name,
                    (unsigned)s.sig_len, (unsigned long)p->sig_bytes);
      g_failures++;
      continue;
    }
    Serial.printf("SET %s n=%lu h=%lu d=%lu hp=%lu a=%lu k=%lu lg_w=%lu m=%lu len=%lu sig_bytes=%lu mac_sha256_blocks=%lu\n",
                  p->name, (unsigned long)p->n, (unsigned long)p->h, (unsigned long)p->d, (unsigned long)p->hp,
                  (unsigned long)p->a, (unsigned long)p->k, (unsigned long)p->lgw, (unsigned long)p->m,
                  (unsigned long)p->len, (unsigned long)p->sig_bytes, (unsigned long)s.mac_blocks);
    // Copies in RAM (a signature received over the network sits in RAM; also needed for the corrupted variants)
    uint8_t *sig = (uint8_t *)malloc(s.sig_len);
    uint8_t *sig_bad = (uint8_t *)malloc(s.sig_len);
    uint8_t *msg = (uint8_t *)malloc(s.msg_len);
    uint8_t *msg_bad = (uint8_t *)malloc(s.msg_len);
    uint8_t pk[2 * SLH_N], pk_other[2 * SLH_N];
    if (!sig || !sig_bad || !msg || !msg_bad) {
      Serial.printf("ERROR out of memory for %s\n", p->name);
      g_failures++;
      free(sig); free(sig_bad); free(msg); free(msg_bad);
      continue;
    }
    memcpy(sig, s.sig, s.sig_len);
    memcpy(sig_bad, s.sig, s.sig_len);
    sig_bad[s.sig_len / 2] ^= 0x01;  // the same byte as in the Mac benchmark
    memcpy(msg, s.msg, s.msg_len);
    memcpy(msg_bad, s.msg, s.msg_len);
    msg_bad[0] ^= 0x01;
    memcpy(pk, s.pk, sizeof pk);
    memcpy(pk_other, s.pk_other, sizeof pk_other);
    for (const slh_hash_backend *hb : kBackends) {
#ifdef SLH_HW_CROSSCHECK
      uint32_t xn0 = slh_hw_xcheck_n, xb0 = slh_hw_xcheck_bad;
#endif
      run_case(p, hb, s.name, "valid", pk, msg, s.msg_len, sig, s.sig_len, 1, s.mac_blocks);
      run_case(p, hb, s.name, "sig_byte_flipped", pk, msg, s.msg_len, sig_bad, s.sig_len, 0, 0);
      run_case(p, hb, s.name, "msg_byte_flipped", pk, msg_bad, s.msg_len, sig, s.sig_len, 0, 0);
      run_case(p, hb, s.name, "wrong_public_key", pk_other, msg, s.msg_len, sig, s.sig_len, 0, 0);
#ifdef SLH_HW_CROSSCHECK
      if (slh_hw_xcheck_n != xn0)
        Serial.printf("XCHECK set=%s backend=%s compared=%lu mismatches=%lu\n", s.name, hb->name,
                      (unsigned long)(slh_hw_xcheck_n - xn0), (unsigned long)(slh_hw_xcheck_bad - xb0));
#endif
    }
    for (const slh_hash_backend *hb : kBackends) measure_stack(p, hb, s.name, pk, msg, s.msg_len, sig, s.sig_len);
    free(sig); free(sig_bad); free(msg); free(msg_bad);
  }
#endif
#ifdef SLH_HW_CROSSCHECK
  Serial.printf("CROSSCHECK hw-ll-2+hw-ll-3 compared=%lu mismatches=%lu\n", (unsigned long)slh_hw_xcheck_n,
                (unsigned long)slh_hw_xcheck_bad);
  g_checks++;
  if (slh_hw_xcheck_n == 0 || slh_hw_xcheck_bad != 0) g_failures++;
#endif
  Serial.printf("SUMMARY checks=%d failures=%d %s\n", g_checks, g_failures,
                g_failures ? "SOME CHECKS FAILED" : "ALL CHECKS PASSED");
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

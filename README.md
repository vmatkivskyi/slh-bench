# slh-bench — SLH-DSA signature verification on the ESP32-C3

Goal: measure SLH-DSA signature **verification** on the ESP32-C3 (RISC-V RV32IMC, 160 MHz) for
SLH-DSA-SHA2-128s and -128f (FIPS 205) and SLH-DSA-SHA2-128-24 (NIST SP 800-230 initial public draft).
Correctness first, then speed.

Status: the implementation passes the official NIST ACVP vectors (every SHA2-128s/128f/128-24 case) and
agrees with OpenSSL 4.1.1 (128s/128f: the same keys and byte-identical deterministic signatures). Board
numbers are in [ESP32-C3 results](#esp32-c3-results). The source state behind each file in `results/` is
recorded in `results/PROVENANCE.txt` (SHA-256 of the sources; the results predate the git history). The repository
is published as a single snapshot; commit hashes quoted below refer to the unpublished development history, and
the published code is the state of the last of them.

A companion repository, [`slh-lean`](https://github.com/vmatkivskyi/slh-lean), holds an executable SLH-DSA verifier in Lean 4 with a
machine-checked completeness proof; it is tested against this C implementation.

## Contents

| Path | What it is |
|---|---|
| `lib/sha256_sw.{h,c}` | portable SHA-256 (FIPS 180-4) |
| `lib/slh_hash.{h,c}` | hash backend interface (vtable `init/update/final/copy`, optional `one_block`): `sw`, `sw-1b`, `hw-mbedtls`, `hw-direct` and `hw-direct-1b` (ESP32 only), `commoncrypto` (macOS only) |
| `lib/slh_dsa.{h,c}` | SLH-DSA, SHA2, category 1, parameters at run time: keygen / sign / verify (internal) + pure external interface with context |
| `mac/par.{h,c}` | Mac accelerator: hooks that compute large trees with threads and cache the 128-24 XMSS tree (128 MB) on disk |
| `mac/slh_tool.c` | CLI: `selftest`, `shaspeed`, `kat`, `gen`, `refsign`, `bench`, `header` |
| `tools/acvp_to_lines.py` | ACVP JSON → line format for `slh_tool kat` (the JSON is only read as data) |
| `vendor-vectors/` | downloaded ACVP vectors (untrusted data; `SOURCE.txt`, `SHA256SUMS`; the files themselves are not committed) |
| `kat/*.lines` | converted vectors (SHA2-128s/128f/128-24 only) |
| `data/<set>/` | keys A/B, messages 0–2 (32 bytes), signatures and `gen_log.txt`, generated on the Mac |
| `cache/` | cache of the full 128-24 XMSS trees (128 MB each; safe to delete, rebuilt on demand) |
| `esp32/slh_verify_bench/` | Arduino sketch; `src/` is a copy of `lib/` (`make sketch-sync`), `bench_vectors.h` is generated |
| `esp32/sha_overhead_bench/` | microbenchmark: the cost of one SHA-256 compression along different paths (hardware in bulk, hardware with the peripheral held, mbedtls, software) |
| `tools/cost_dist.c` | distribution of the verification cost over signatures, and its upper bound |
| `results/` | raw output of every run this README relies on |

Parameters (checked by `slh_tool selftest`; `len1`/`len2` are derived from `lg_w`, not hard-coded):

| Set | n | h | d | h' | a | k | lg_w | m | w | len1 | len2 | len | signature, B |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 16 | 63 | 7 | 9 | 12 | 14 | 4 | 30 | 16 | 32 | 3 | 35 | 7856 |
| SLH-DSA-SHA2-128f | 16 | 66 | 22 | 3 | 6 | 33 | 4 | 34 | 16 | 32 | 3 | 35 | 17088 |
| SLH-DSA-SHA2-128-24 | 16 | 22 | 1 | 22 | 24 | 6 | 2 | 21 | 4 | 64 | 4 | 68 | 3856 |

Limitations: n = 16 only (SHA2, category 1, FIPS 205 §11.2.1); not constant-time; HashSLH-DSA (pre-hash) is
**not** implemented in C (see below for how the pre-hash vectors were still exercised). This is code for
cross-checking and benchmarking verification, not a signing library for production.

**Known difference from the Lean model ([`slh-lean`](https://github.com/vmatkivskyi/slh-lean)): public key length.** `slh_verify*` in C
takes `pk` as a pointer without a length and reads exactly 32 bytes; the Lean verifier takes a `ByteArray` and
returns `false` for a key of any other length. So differential C ↔ Lean tests must **not** feed a key of the
wrong length: C would not reject it (it would read foreign bytes or run past the buffer), and the mismatch
would be an artefact of the API, not a bug. `slh_tool kat` checks the length before calling the library; any
firmware that uses this code must do the same.

## Validation against the NIST vectors

Source: `github.com/usnistgov/ACVP-Server`, `gen-val/json-files`, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01), files `internalProjection.json`
(plus `expectedResults.json` as a cross-check: 0 disagreements between the two).

Besides the `FIPS205` revision, the repository has a **`FIPS205-tr1`** revision in which NIST already
publishes vectors for `SLH-DSA-SHA2-128-24` (and for other SP 800-230 sets: 192-24, 256-24, SHAKE-…). So
official ACVP sample vectors (`isSample: true`) exist for 128-24, and the implementation passes them. SP 800-230
is still a draft, so the vectors may change with the standard.

Summary (all runs with the `sw` backend; `results/kat_*`):

| File | Set | keyGen | sigVer internal | sigVer pure | sigVer preHash | sigGen internal | sigGen pure | sigGen preHash |
|---|---|---|---|---|---|---|---|---|
| FIPS205 | 128s | 10/10 | 14/14 | 14/14 | 14/14 | 14/14 | 14/14 | 24/24 |
| FIPS205 | 128f | 10/10 | 14/14 | 14/14 | 14/14 | 14/14 | 14/14 | 24/24 |
| FIPS205-tr1 | 128s | 10/10 | 14/14 | 14/14 | 14/14 | 14/14 | 14/14 | 24/24 |
| FIPS205-tr1 | 128f | 10/10 | 14/14 | 14/14 | 14/14 | 14/14 | 14/14 | 24/24 |
| FIPS205-tr1 | 128-24 | 5/5 | 14/14 | 14/14 | 14/14 | 14/14 | 14/14 | 24/24 |

- Each sigVer group has 12 negative cases (modified message, modified R / SIG_FORS / SIG_HT, signature too
  short / too long); all are rejected as expected.
- sigGen: deterministic and randomised (`additionalRandomness`) groups; every signature is compared byte for
  byte with the reference and additionally verified with our own verify.
- Pre-hash (HashSLH-DSA): `tools/acvp_to_lines.py` builds `M' = 0x01 || |ctx| || ctx || OID || PH(M)`
  (hashlib; SHA-512/224 and /256 in pure Python with a self-test), and the C code calls the internal
  functions. These cases therefore exercise the SLH-DSA core on other `M'`, not a C implementation of
  HashSLH-DSA.
- Cross-checks: every 128s/128f file (both revisions, keyGen/sigVer/sigGen) and the 128-24 sigVer file also
  pass with the `commoncrypto` backend (`results/kat_cc_128s_128f.txt`); both SHA-256 backends `sw` and
  `commoncrypto` pass the FIPS 180-2 examples (`selftest`).
- Harness control: a sigVer file with inverted expectations gives 84/84 FAIL, so the harness can fail.
- The acceleration hooks (threads + tree cache) were checked against the plain single-threaded path: a
  single-threaded 128-24 signature without hooks or cache (`refsign`, 481.4 s) is byte-identical to
  `sig_0.bin` produced through the hooks (`results/refsign_128-24.txt`); all 128-24 keyGen KATs pass through
  the hooks.

## 128-24 on the Mac

Mac: Intel Core i9-9880H (x86_64, 8 cores / 16 threads), macOS 26.7.3, Apple clang 21, `-O3 -march=native`.
Keys are deterministic (`SHA-256("slh-bench/<A|B>/<set>/<field>")[0:16]`), messages are
`SHA-256("slh-bench/message/<i>")` (32 bytes, like a firmware image digest), signatures are pure SLH-DSA with
an empty context, deterministic (`opt_rand = PK.seed`).

| Operation | Time (wall) | SHA-256 compressions | Conditions |
|---|---|---|---|
| keygen 128-24, key A | 49.96 s | 1 220 542 464 | 16 threads, `sw` |
| keygen 128-24, key B | 54.51 s | 1 220 542 464 | 16 threads, `sw` |
| sign 128-24, msg 0/1/2 | 13.58 / 13.38 / 13.35 s | 301 990 495 | 16 threads, XMSS tree from the disk cache (only FORS is computed) |
| sign 128-24, msg 0, reference | 481.4 s | 1 522 532 356 | 1 thread, no hooks, no cache (tree + FORS from scratch) |
| keygen 128s / 128f | 0.089 / 0.001 s | 292 352 / 4 568 | 1 thread |
| sign 128s / 128f | 0.62–0.66 / 0.028–0.032 s | ≈2.218 M / ≈106.5 k | 1 thread |

The 128-24 signature is **3856 bytes**: by the formula `n(1 + k(1+a) + h + d·len)`, in the actual
`data/SLH-DSA-SHA2-128-24/sig_*.bin`, and in every NIST tr1 vector.

## Verification on the Mac (for reference)

`results/mac_verify_bench.txt`, 200 iterations, one thread, 32-byte message. The number of calls does not
depend on the backend; compressions include one `PK.seed` block per verification. **The numbers in the table
are for the built-in test vector (key A, message 0), not a constant of the set:** see the next section.

| Set | case | SHA-256 calls | compressions | `sw`, µs | `commoncrypto`, µs |
|---|---|---|---|---|---|
| 128s | valid | 2145 | 2214 | 737 | 568 |
| 128f | valid | 6203 | 6413 | 1902 | 1500 |
| 128-24 | valid | 296 | 317 | 103 | 77 |

The negative cases (a signature byte, a message byte, the wrong key) are all rejected; their cost is close to
the valid case (the WOTS+ chains have different lengths, so the number of F calls differs slightly). Timing on
this laptop varies by ±20 % (turbo frequency); for the ESP32 only the compression counts matter.

## The verification cost depends on the signature

Each WOTS+ chain is walked `w − 1 − digit` steps, so the number of F calls, and with it the number of
compressions and the time, varies from signature to signature. `tools/cost_dist.c` → `results/cost_dist.txt`
(32-byte message, pure, empty context):

| Set | sample | compressions: mean | σ | min–max in the sample | hard upper bound |
|---|---|---|---|---|---|
| 128s | 100 real signatures | 2194.8 | 86 | 1944–2379 | 3894 |
| 128s | 5000, proxy | 2195.1 | 81 | 1899–2484 | 3894 |
| 128f | 300 real signatures | 6397.6 | 136 | 5993–6818 | 11753 |
| 128f | 5000, proxy | 6409.7 | 141 | 5903–6908 | 11753 |
| 128-24 | 3 real signatures | 317 / 293 / 293 | — | — | 398 |
| 128-24 | 5000, proxy | 299.4 | 8.6 | 263–335 | 398 |

Mean number of SHA-256 calls: 128s — 2126, 128f — 6188–6200, 128-24 — 278.

- "Proxy" means one real signature checked against random messages: verification fails, but the chains follow
  the digits of the hash outputs exactly as in the valid case. For 128s and 128f the proxy agrees with real
  signatures within the sampling error; for 128-24 it is the only cheap option (a signature takes minutes).
- The upper bound is analytic: the worst-case WOTS+ encoding (510 steps per layer at `lg_w = 4`, 201 at
  `lg_w = 2`) on every layer. **A firmware timeout should be derived from the bound, not from the mean.**
- **The bound in the table holds for a 32-byte message only.** `H_msg` hashes the whole message, so for the
  pure interface with a context of `c` bytes and a message of `L` bytes:

  `compressions ≤ B₃₂ − 2 + ⌈(59 + c + L) / 64⌉`, where `B₃₂` = 398 / 3894 / 11753 (128-24 / 128s / 128f)

  (59 = R 16 + PK.seed 16 + PK.root 16 + the M′ header 2 + SHA-256 padding 9; `L = 32, c = 0` gives `B₃₂`).
  The library feeds the `L`-dependent part in one `update` call, i.e. through the hardware SHA in bulk at
  **~150 cycles per block** (measured, see [Where the 3350 cycles go](#where-the-3350-cycles-go-the-driver-not-the-hardware)),
  not at 3350: 1 MiB ≈ 16 385 blocks ≈ 15 ms in hardware (calculated) or ≈ 640 ms in software (×6278). Signing a
  32-byte image digest instead of the image keeps the bound at `B₃₂`; a whole firmware image would not fit in
  the ESP32-C3's RAM anyway.
- The older figure "1948" (dump from `tools/dump_verify.c`) is a different vector: key `10..1f/20..2f/00..0f`,
  message "abc", internal interface; that is 1948 F/H/T calls = 1950 SHA-256 calls = 2018 compressions. The
  counting method is the same as for 2145 / 2214.

## ESP32-C3: build, flash, run

Arduino core `esp32:esp32` 3.3.10 (ESP-IDF v5.5.4), `CONFIG_MBEDTLS_HARDWARE_SHA=y`: `mbedtls_sha256_*` links
against `esp_sha_dma` (hardware SHA through GDMA; checked against the ELF symbols).

For each set the sketch checks 4 cases (valid; `sig_byte_flipped` — byte `sig_len/2`; `msg_byte_flipped` —
byte 0; `wrong_public_key` — key B of the same set) × 5 backends (`hw-mbedtls`, `hw-direct`, `hw-direct-1b`, `sw`,
`sw-1b`; the 2026-12-06 runs below had only `hw-mbedtls`, `hw-direct` and `sw`), each
`BENCH_ITERS` = 10 times, from copies in RAM. It prints `RESULT set=… case=… backend=… result=… status=…
avg_cycles=… min_cycles=… max_cycles=… avg_us=… cycles_per_us=… cpu_mhz=… sha256_calls=… sha256_blocks=…`
lines and a final `SUMMARY … ALL CHECKS PASSED`. For the valid cases `sha256_blocks` must match the Mac for the
same built-in vector: 2214 / 6413 / 317. This checks that the board computes the same thing; the sketch
compares by itself (`blocks_vs_mac=match`; a mismatch gives `status=FAIL`). `cycles_per_us` ≈ 160 checks the
cycle counter.

Size (output of `arduino-cli compile`):

| Variant | FQBN / flags | Flash | RAM (globals) |
|---|---|---|---|
| USB CDC (native USB, `/dev/cu.usbmodem*`), `-Os` | `esp32:esp32:esp32c3:CDCOnBoot=cdc` | 332 248 B (25 %) of 1 310 720 | 14 688 B (4 %) of 327 680 |
| UART bridge (`/dev/cu.usbserial-*`, `/dev/cu.wchusbserial*`), `-Os` | `esp32:esp32:esp32c3` | 312 446 B (23 %) | 13 428 B (4 %) |
| USB CDC, `-O2` | `… --build-property compiler.optimization_flags=-O2` | 336 632 B (25 %) | 14 688 B (4 %) |

The signatures sit in flash as `const` (~29 KB) and are copied to the heap for the run (up to 2×17 KB for 128f).

```sh
make && make sketch-sync                     # after changing lib/
./build/slh_tool header data esp32/slh_verify_bench/bench_vectors.h   # after changing data/

arduino-cli board list                       # find the port
PORT=/dev/cu.usbmodem1101                    # use your own

# board with native USB (most C3 SuperMini / DevKitM boards with USB-C and no bridge):
arduino-cli compile --upload -p "$PORT" --fqbn esp32:esp32:esp32c3:CDCOnBoot=cdc esp32/slh_verify_bench
# board with a USB-UART bridge (CP210x/CH34x): --fqbn esp32:esp32:esp32c3

arduino-cli monitor -p "$PORT" -c baudrate=115200 | tee results/esp32_run_$(date +%Y%m%d_%H%M).txt
```

The sketch waits up to 5 s for the host and starts 1.5 s after it connects; if the beginning was missed, send
any character from the monitor and the run repeats. If the board does not enter download mode, hold BOOT
(GPIO9) while pressing RESET. Second series with `-O2` (it only affects `sw`; the hardware path is in the
precompiled IDF):

```sh
arduino-cli compile --upload -p "$PORT" --fqbn esp32:esp32:esp32c3:CDCOnBoot=cdc \
  --build-property compiler.optimization_flags=-O2 esp32/slh_verify_bench
```

### ESP32-C3 results

Board: ESP32-C3 SuperMini (chip rev 4, native USB), CPU 160 MHz, IDF v5.5.4, 2026-12-06, BENCH_ITERS = 10.
Raw output: `results/esp32c3_supermini_Os.txt`, `results/esp32c3_supermini_O2.txt`. Both runs report
`SUMMARY checks=36 failures=0 ALL CHECKS PASSED` and `cycles_per_us=160.0`; all 9 valid cases have
`blocks_vs_mac=match`, and every negative case is rejected by all three backends. The `hw-direct` backend
(hardware SHA driven directly, peripheral acquired once per verification, acquisition included in the measured
time) is explained in [Where the 3350 cycles go](#where-the-3350-cycles-go-the-driver-not-the-hardware).

Built-in valid vector (key A, message 0):

| Set | backend | compressions | `-Os`: cycles | `-Os`: ms | `-O2`: cycles | `-O2`: ms |
|---|---|---|---|---|---|---|
| 128s | hw-mbedtls | 2214 | 7 438 908 | 46.49 | 7 256 798 | 45.36 |
| 128s | **hw-direct** | 2214 | 3 884 801 | **24.28** | 3 401 278 | **21.26** |
| 128s | sw | 2214 | 16 249 104 | 101.56 | 15 213 536 | 95.09 |
| 128f | hw-mbedtls | 6413 | 21 453 899 | 134.09 | 20 933 762 | 130.84 |
| 128f | **hw-direct** | 6413 | 11 186 982 | **69.92** | 9 792 933 | **61.21** |
| 128f | sw | 6413 | 47 000 494 | 293.75 | 44 007 499 | 275.05 |
| 128-24 | hw-mbedtls | 317 | 1 059 820 | 6.62 | 1 029 959 | 6.44 |
| 128-24 | **hw-direct** | 317 | 572 514 | **3.58** | 502 289 | **3.14** |
| 128-24 | sw | 317 | 2 342 301 | 14.64 | 2 192 232 | 13.70 |

The spread over the 10 iterations is at most 1400 cycles (under 0.15 %). An earlier run with two backends
(before `hw-direct` existed) gave the same numbers for `hw-mbedtls` and `sw` within 0.3 %.

Cycles per compression (all 12 cases of each backend: 3 sets × the valid and 3 negative cases, i.e. 12
different compression counts):

| Backend | `-Os` | `-O2` |
|---|---|---|
| hw-mbedtls | 3334–3361 | 3238–3279 |
| hw-direct | 1744–1813 | 1527–1588 |
| sw | 7329–7396 | 6862–6922 |

Time is linear in the number of compressions (deviation up to 4 % for `hw-direct`, up to 1 % for the others), so
the time for an arbitrary signature is a **calculation**, not a measurement: compressions from
[the cost section](#the-verification-cost-depends-on-the-signature) × cycles per compression (`-Os`; the bound
uses the largest measured cycles per compression):

| Set | hw-mbedtls: mean / bound | hw-direct: mean / bound |
|---|---|---|
| 128-24 | 6.3 / 8.4 ms | 3.3 / 4.5 ms |
| 128s | 46.0 / 81.8 ms | 24.4 / 44.1 ms |
| 128f | 134.2 / 246.9 ms | 71.3 / 133.2 ms |

Software SHA is 2.2× slower than `hw-mbedtls` and 4.2× slower than `hw-direct` (`-Os`). **That is a ratio of
unoptimised paths, not a property of the chip**; see the next section.

### Where the 3350 cycles go: the driver, not the hardware

`esp32/sha_overhead_bench/` measures the same F call (state after the `PK.seed` block precomputed, then one
compression) along different paths, 2000 times; every hardware result is checked against the software one
(`results/esp32c3_sha_overhead_{Os,O2}.txt`, both `ALL CHECKS PASSED`):

| Path | cycles per compression, `-Os` | `-O2` |
|---|---|---|
| `mbedtls_bulk` — one call over 16 KiB (the hardware cost of a block without per-call overhead) | 151.8 | 150.3 |
| `hw_direct` — peripheral acquired **once**; per call: write state, `esp_sha_block`, read state | 712.2 | 713.2 |
| `mbedtls_thash` — `clone` + `update` + `finish` on every call, as in the library (`hw-mbedtls`) | 3024.7 | 3027.0 |
| `sw_thash` — state copy + `update` + `final`, as in the library (`sw`) | 6926.6 | 6583.1 |
| `sw_compress` — only the compression function of the portable SHA-256 | 6277.7 | 6072.7 |

Findings:

- **Going through mbedtls on every call costs ~20× the compression itself in hardware** (3025 vs 150). In the
  full verification the library wrapper (counters, vtable) adds another ~320 cycles per call, hence 3350.
- Holding the peripheral for the whole verification is ×4.2 against `mbedtls_thash` in the microbenchmark, but
  **only ×1.9 in the full verification**: the `hw-direct` backend in the library takes 1744–1813 cycles per
  compression (`-Os`), 24.3 ms for 128s (measured, table above). On top of the 712 cycles of the microbenchmark,
  ~1050 cycles go to software buffering and padding in the backend, state copies, addresses and the library's
  counters. Of the 712 cycles, ~560 are writing and reading the state through registers; the hardware floor is ~150.
- **The slowness of the software path is not `-Os`:** `-O2` speeds up the compression function itself by only
  3 %. ~6100–6300 cycles per block is a property of this straightforward portable implementation on RV32IMC;
  an optimised software SHA-256 was not tried.
- Numbers for SLH-DSA on this chip should therefore be quoted together with the path, e.g. "through the
  ESP-IDF 5.5.4 mbedtls driver" or "hardware driven directly, peripheral held for the verification", and not as
  the speed of the ESP32-C3's SHA hardware. The `hw-direct` wrapper is not optimised (every compression writes
  and reads the state, even when blocks of one hash follow each other).
- In `hw-direct` the wrapper (~1050 cycles) costs more than the compression (~712). The next section removes
  the part of it that the generic `update`/`final` buffering causes.

### One-block path for F, H and PRF

After the cached `PK.seed` block, the inputs of F (22 + 16 bytes), H (22 + 32) and PRF (22 + 16) fit, together
with the SHA-256 padding, into exactly one block. With a backend that offers `one_block`, `thash` in
`lib/slh_dsa.c` assembles that block itself (ADRSc, input, `0x80`, zeros, bit length) and the backend compresses
it from the seeded state; T and `H_msg` still take the generic path. Two backends have it: `hw-direct-1b`
(write the seeded state to the peripheral, `esp_sha_block`, read the state back) and `sw-1b` (the same on the
portable compression function). Call and compression counts are identical to the generic path.

Correctness: on the Mac `sw-1b` passes `selftest` and the ACVP files sigVer FIPS205 and FIPS205-tr1 (128s, 128f,
128-24), sigGen FIPS205 and keyGen FIPS205 with `total_fail=0`; sigGen compares every signature byte for byte
with NIST's, so F, H and PRF on the new path produce the same bytes. On the board every case of all five
backends passes (`SUMMARY checks=60 failures=0 ALL CHECKS PASSED` in both series) with `blocks_vs_mac=match`
for every valid case.

Board, chip and IDF as above, 2026-12-08, development commit `2a99f33`, five backends in one firmware image. Raw
output: `results/esp32c3_supermini_1b_Os.txt`, `results/esp32c3_supermini_1b_O2.txt`. Built-in valid vector:

| Set | backend | `-Os`: ms | `-O2`: ms | cycles per compression, `-Os` | `-O2` |
|---|---|---|---|---|---|
| 128s | hw-mbedtls | 46.70 | 45.49 | 3374–3377 | 3286–3289 |
| 128s | hw-direct | 24.46 | 21.52 | 1767 | 1555–1556 |
| 128s | **hw-direct-1b** | **18.61** | **16.62** | 1345–1346 | 1201–1202 |
| 128s | sw | 101.77 | 95.22 | 7355 | 6881–6882 |
| 128s | sw-1b | 98.12 | 92.56 | 7090–7091 | 6689–6690 |
| 128f | hw-mbedtls | 134.71 | 131.23 | 3360–3363 | 3273–3277 |
| 128f | hw-direct | 70.43 | 61.98 | 1757 | 1546–1547 |
| 128f | **hw-direct-1b** | **53.69** | **47.91** | 1339–1340 | 1195–1196 |
| 128f | sw | 294.38 | 275.44 | 7344–7345 | 6872 |
| 128f | sw-1b | 283.97 | 267.89 | 7085 | 6684 |
| 128-24 | hw-mbedtls | 6.65 | 6.46 | 3352–3357 | 3250–3260 |
| 128-24 | hw-direct | 3.60 | 3.18 | 1818–1824 | 1604–1607 |
| 128-24 | **hw-direct-1b** | **2.74** | **2.46** | 1384–1390 | 1243–1250 |
| 128-24 | sw | 14.67 | 13.72 | 7404–7411 | 6927–6933 |
| 128-24 | sw-1b | 14.11 | 13.32 | 7121–7124 | 6720–6728 |

The cycle ranges are over the 4 cases of each set (valid and the three negative ones). The three backends that
already existed reproduce the 2026-12-06 numbers within 0.7 % (e.g. 128s `hw-direct` 24.46 vs 24.28 ms), a
code-layout effect of the larger image.

What this shows:

- The one-block path saves ~420 cycles per compression in hardware (1767 → 1345, `-Os`) but only ~265 in
  software (7355 → 7090), where the compression itself dominates.
- `hw-direct-1b` spends ~1345 cycles per compression, of which the microbenchmark attributes ~712 to the
  peripheral (state write, block, state read) and ~150 to the compression proper. The remaining ~630 cycles per
  call are the SLH-DSA code around the hash: address setters, block assembly, chain and tree bookkeeping,
  counters. With the driver overhead gone, the hardware does about a ninth of the work.
- The next step would be cheaper state transfer to the peripheral (~560 of the 712 cycles are writing and
  reading 8 state words through the ESP-IDF calls); it was not attempted.

### Stack and code size

Stack: the firmware runs each verification once more in a fresh FreeRTOS task with a 16 KB stack and reports
`16384 − uxTaskGetStackHighWaterMark` (ESP-IDF reports bytes); the `slh_ctx` is on that stack, as it would be
in a caller. Raw output: `results/esp32c3_supermini_stack_{Os,O2}.txt` (2026-12-08, development commit `492d8bd`, the code published here; both
series 75/75 checks passed, and the timing lines agree with the runs above within 0.12 % at `-Os` and 1.12 % at
`-O2`).

| Backend | `-Os`: bytes (128s / 128f / 128-24) | `-O2`: bytes |
|---|---|---|
| hw-mbedtls | 2908 / 2900 / 2800 | 2860 / 2868 / 2740 |
| hw-direct | 2736 / 2728 / 2724 | 2656 / 2648 / 2628 |
| hw-direct-1b | 2628 / 2652 / 2648 | 2612 / 2620 / 2600 |
| sw | 2808 / 2816 / 2804 | 2760 / 2768 / 2756 |
| sw-1b | 2780 / 2772 / 2776 | 2780 / 2772 / 2776 |

Code size, from the linker map of the benchmark image (only sections placed in the image, debug sections
excluded): `slh_dsa.c` 4230 B text + 60 B rodata, `slh_hash.c` (all five backends) 738 + 171 B, `sha256_sw.c`
974 + 288 B; 6461 B of flash in total at `-Os` (7963 B at `-O2`) and 232 B of static RAM. Signing and key
generation are not linked because the sketch does not call them. The ESP-IDF SHA driver and mbedTLS are not
counted; they are part of the platform image either way.

## Reproducing the validation on the Mac

```sh
make && ./build/slh_tool selftest
V=vendor-vectors
python3 -I tools/acvp_to_lines.py sigVer-FIPS205 $V/SLH-DSA-sigVer-FIPS205/internalProjection.json \
  $V/SLH-DSA-sigVer-FIPS205/expectedResults.json > kat/sigVer-FIPS205.lines     # likewise for the other files
./build/slh_tool kat kat/sigVer-FIPS205.lines --backend sw          # or --backend cc
./build/slh_tool kat kat/keyGen-FIPS205-tr1.lines --set 128-24 --threads 16   # ~1 min per key
./build/slh_tool gen 128-24 data --threads 16 --cache cache
./build/slh_tool refsign 128-24 data        # single-threaded reference without hooks, ~8 min
./build/slh_tool bench 128-24 data --iters 200 --backend sw
```

`vendor-vectors/` is not committed: fetch the ACVP-Server commit named in `vendor-vectors/SOURCE.txt` and check
the files against `vendor-vectors/SHA256SUMS`.

## License

Code: [Apache-2.0](LICENSE) (`NOTICE`). The NIST ACVP vectors in this repository are under NIST's terms, not
Apache-2.0: source, changes and NIST's notice verbatim are in [`THIRD_PARTY_NIST.md`](THIRD_PARTY_NIST.md).

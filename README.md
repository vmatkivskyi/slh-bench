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
| `lib/slh_hash.{h,c}` | hash backend interface (vtable `init/update/final/copy`, optional `one_block` and `one_block_cont`): `sw`, `sw-1b`, `sw-1b-cont` (test only), `hw-mbedtls`, `hw-direct`, `hw-direct-1b`, `hw-ll-1b` and `hw-ll-2` (ESP32 only), `commoncrypto` (macOS only) |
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
| `tools/decomp.py` | splits the `hw-ll-1b` → `hw-ll-2` saving from a `-DSLH_LL_DECOMP` run |
| `tools/gen_lengths.c` | valid 128s signatures with other message and context lengths for the board (`-DSLH_LENGTH_CHECK`) |
| `esp32/slh_ota_demo/`, `tools/ota_sign.c`, `tools/ota_send.py`, `tools/ota_demo_run.sh` | post-quantum signed OTA demo (see its section) |
| `tools/layout_annotate.py` | layout experiment: puts the verifier code in flash or IRAM and shifts it by a pad of N bytes |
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

ESP32-C6 (2026-12-09): both sketches compile with `--fqbn esp32:esp32:esp32c6:CDCOnBoot=cdc` (`-O2`: 317 610 B
and 280 038 B). The only change needed was the name of the message registers, `SHA_M_MEM` on the C6 instead of
`SHA_TEXT_BASE` (same offset 0x80; a fallback in `lib/slh_hash.h`, the C3 code is unchanged). Not run yet: no
board.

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

### Inline register helpers instead of the ESP-IDF calls (2026-12-09)

The backend `hw-ll-1b` is `hw-direct-1b` with the one-block path rewritten on the inline `hal/sha_ll.h` helpers
(`sha_ll_write_digest`, `sha_ll_fill_text_block`, `sha_ll_continue_block`, `sha_ll_busy`, `sha_ll_read_digest`):
no function calls into ESP-IDF and no all-zero state check, same locking (`esp_sha_acquire_hardware`). Raw output:
`results/esp32c3_sha_overhead_ll_{Os,O2}.txt` (microbenchmark) and `results/esp32c3_supermini_ll_{Os,O2}.txt`
(full verification, six backends, 90/90 checks passed in both series, `blocks_vs_mac=match`; the existing
backends agree with the 2026-12-08 runs within 0.12 % at `-Os` and 1.06 % at `-O2`).

Microbenchmark, cycles per compression for the call pattern of F:

| Path | `-Os` | `-O2` |
|---|---|---|
| `hw_direct` — ESP-IDF calls (as before) | 714.8 | 712.2 |
| `hw_ll_read8` — inline helpers, all 8 state words read | 559.2 | 539.1 |
| `hw_ll_read4` — inline helpers, only the 4 words a 16-byte output needs | 503.6 | 483.1 |
| `mbedtls_bulk` — one call over 16 KiB (hardware floor) | 150.8 | 155.8 |

Full verification, built-in valid vector:

| Set | `hw-direct-1b`, `-Os` / `-O2` (ms) | **`hw-ll-1b`**, `-Os` / `-O2` (ms) | `hw-ll-1b` cycles per compression |
|---|---|---|---|
| 128s | 18.59 / 16.58 | **17.08 / 14.38** | 1234–1235 / 1039 |
| 128f | 53.63 / 47.80 | **49.27 / 41.43** | 1229 / 1033–1034 |
| 128-24 | 2.74 / 2.45 | **2.53 / 2.15** | 1279–1286 / 1087–1091 |

What this shows: the function calls and the zero-state check of the ESP-IDF wrappers cost ~160–175 cycles per
compression; reading 4 instead of 8 state words would save ~55 more (not used in the backend, whose interface
returns the full digest). About 480–560 cycles remain even on the inline helpers: 28–32 accesses to the
peripheral's registers (8 state writes, 16 block writes, 4–8 reads) plus the wait, against ~150 cycles for the
compression itself when the hardware is fed by DMA. Most of the former "~560 cycles of state transfer" is
therefore the register interface of the peripheral, not the library. Stack use of `hw-ll-1b` is 2.6 KB, as for
`hw-direct-1b`.

#### Where the remaining ~540 cycles go (measured, 2026-12-09)

Extra microbenchmark paths (`results/esp32c3_sha_overhead_reg_{Os,O2}.txt`, both `ALL CHECKS PASSED`):

| Measurement | `-Os` | `-O2` |
|---|---|---|
| one write to a SHA text register (no compression started) | 18.9 cycles | 14.2 cycles |
| one read of a SHA state register | 15.5 cycles | 14.2 cycles |
| busy-flag polls per compression on the inline path | 5.00 | 6.99 |
| text registers keep the block after a compression | yes | yes |

At `-O2`: 8 state writes + 16 block writes + 8 state reads = 32 accesses × 14.2 ≈ 454 cycles, plus ~7 polls ×
14.2 ≈ 99 cycles while the compression runs, ≈ 554 cycles against 539.6 measured for `hw_ll_read8`. The cost on
the inline path is therefore the register interface of the peripheral. Two savings remain untaken: reading only
the 4 state words a 16-byte output needs (measured: ~56 cycles), and not rewriting the block words that did not
change, since the text registers keep their content (in a WOTS+ chain only 6 of the 16 words change between
consecutive calls of F; ~10 × 14.2 ≈ 140 cycles, estimated).

What the ESP32-C3 Technical Reference Manual (v1.4, chapter 21) says: `SHA_M_n_REG` are read/write registers
that "store the nth 32-bit piece of the message"; that they keep it after a compression is not stated in so many
words, so here it is an experimentally checked property of chip revision 4. The manual does state, in the note to
the typical SHA flow, that software "can also write the next message block … in registers SHA_M_n_REG … while the
hardware starts SHA calculation, to save time", so overlapping the block writes with the compression is a
documented use of the peripheral.

Cross-build stability of the full verification: the `-Os` timings of the 60 cases common to the three builds of
2026-12-08/09 agree within 0.12 % (128s `hw-direct-1b`: 18.61 / 18.59 / 18.59 ms), the `-O2` timings within
1.13 %; the `hw_direct` microbenchmark path measured 712.2–714.8 cycles in all builds.

Caveat: at `-Os` the same `hw_ll_read8` loop measured 654.0 cycles in this build and 559.2 in the previous one;
at `-O2` the two builds agree (539.6 and 539.1). Microbenchmark numbers at `-Os` are sensitive to code layout;
conclusions above use `-O2`.

### Partial block writes in WOTS+ chains and 4-word reads: `hw-ll-2` (2026-12-09)

`hw-ll-2` is `hw-ll-1b` plus two changes. (1) In a WOTS+ chain, `chain()` in `lib/slh_dsa.c` calls the
backend's `one_block_cont` for every step after the first; between consecutive steps only words 4..9 of the block
change (hash address, input, start of padding), and since the SHA text registers keep their content, only those
six words are written. The first step of a chain and every other hash (H, PRF, T, H_msg) write the whole block, so
no state outside one function has to stay in sync. (2) Only the 4 state words of a 16-byte output are read (the
`one_block` contract now promises the first 16 bytes only; `thash` is its only caller and reads 16).

Checks: on the Mac the test backend `sw-1b-cont`, which emulates an engine that keeps the block (per-thread copy,
words 4..9 updated in `one_block_cont`), passes selftest and the ACVP files sigVer FIPS205 and tr1, sigGen
FIPS205 (byte-identical signatures), keyGen FIPS205 and keyGen tr1 for 128-24 with 16 threads, all
`total_fail=0`. On the board a cross-check build (`-DSLH_HW_CROSSCHECK`) compares every `hw-ll-2` one-block result
with the portable compression during the real verifications: `CROSSCHECK hw-ll-2 compared=777132 mismatches=0`
(`results/esp32c3_supermini_ll2_xcheck_O2.txt`). Timing runs: `results/esp32c3_supermini_ll2_{Os,O2}.txt`, seven
backends, 105/105 checks passed in both series, `blocks_vs_mac=match`.

| Set | `hw-ll-1b`, `-Os` / `-O2` (ms) | **`hw-ll-2`**, `-Os` / `-O2` (ms) | `hw-ll-2` cycles per compression, `-O2` |
|---|---|---|---|
| 128s | 17.49 / 14.40 | **11.95 / 10.15** | 732–735 |
| 128f | 50.48 / 41.55 | **33.29 / 28.51** | 709–713 |
| 128-24 | 2.59 / 2.15 | **2.35 / 1.88** | 950–976 |

128-24 gains less because with `w = 4` a chain has at most 3 steps, so few calls are continuations.

**Where the saving comes from.** At `-O2` the saving is ~306 cycles per compression (128s), about twice what the
register costs predict. The earlier note here ("~200 estimated, ~100 unexplained") assumed that every compression is
a continuation; counted, 128s has 2135 one-block calls, 1658 of them continuations, which predicts only ~161. A
diagnostic build (`-DSLH_LL_DECOMP`, 2026-12-09) adds two steps between the backends and counts the calls:
`hw-ll-r4` (only the 4-word read), `hw-ll-c16` (also the continuation code path in `chain()`, but the continuation
still writes all 16 words), and `sw-1b-c` (`sw-1b` through the same continuation path). Raw output:
`results/esp32c3_supermini_decomp_O2.txt`, 90/90 checks passed; split by `tools/decomp.py`:

| Step (128s, `-O2`) | per call | share of the 674 k cycles |
|---|---|---|
| 10 block writes skipped (`hw-ll-c16` → `hw-ll-2`) | 140.5 per continuation = 14.1 per word | 233 k |
| 4 state words not read (`hw-ll-1b` → `hw-ll-r4`) | 80.5 per one-block call = 20.1 per word | 172 k |
| **code path** (`hw-ll-r4` → `hw-ll-c16`) | **162.6 per continuation**; in software `sw-1b` → `sw-1b-c`: 161.1 | 270 k |

The writes cost what the microbenchmark says. The largest part is not the peripheral at all: it is the same ~161
cycles in a pure software build. A continuation goes through `slh_F_cont`, which the compiler inlines into
`chain()` with constant lengths; an ordinary F goes through the generic `thash()` (a call with 11 saved registers and
a stack check, `memcpy`/`memset` with run-time lengths, and an 8-iteration loop of 64-bit shifts that writes the bit
length). A second build that writes the bit length directly (then the flag `-DSLH_FILL_NOLOOP`, now the default, see
the next section: `inl ≤ 55`, so only the last two
bytes are non-zero; ACVP sigVer and sigGen pass on the Mac; `results/esp32c3_supermini_decomp_noloop_O2.txt`, 90/90)
halves the code-path step to ~84 cycles: the loop alone costs ~72 cycles per `thash` one-block call, and removing it
makes `hw-ll-1b` 6.6 % faster (128s 14.51 → 13.55 ms in this build pair). The other ~84 cycles are the call into the
generic `thash()`. 128f gives the same figures (140.9, 80.5, 162.4).

So the register trick in `hw-ll-2` accounts for about a third of its gain over `hw-ll-1b` (128s: 1.46 ms of
4.22 ms); the rest needs no undocumented property. The step `hw-ll-c16`, which writes the whole block every time,
verifies 128s in 11.75 ms (11.60 ms without the loop), against 10.30 ms for `hw-ll-2` in the same build.

Still open: a state-register read costs 20.1 cycles per word inside the verification and 14.0 in the tight
microbenchmark loop (`hw_ll_read8` − `hw_ll_read4`), ~24 cycles per call that are not explained; and the isolated
continuation in the microbenchmark (`hw_ll_cont6`: state 8, text 6, read 4) takes 320.0 cycles against 483.1 for
`hw_ll_read4`, i.e. 16.3 cycles per skipped write against 14.1 in the verification
(`results/esp32c3_sha_overhead_cont6_O2.txt`). Register costs thus depend on the surrounding code by up to ~6 cycles
per access. The call counters of the diagnostic build sit in the measured path (only in that build), so the
code-path figure is low by about one 64-bit counter increment per continuation, and `hw-ll-2` runs 1.4 % slower
there (128s 10.30 ms) than in the timing build above (10.15 ms); the decomposition compares backends within one
build.

A first build of this change slowed the other one-block backends by 2–8 %: moving the block assembly into a
separate function stopped the compiler from inlining it. `one_block_fill` is now `always_inline`; in the build
above the existing backends agree with the previous build within 1 % at `-O2` (`hw-ll-1b` ±0.3 %) and within
1.1 % at `-Os`, except `hw-ll-1b` at `-Os` (+2.2–2.5 %).

Not used in production firmware as is: skipping block writes relies on an experimentally checked property of
chip revision 4 (see above), not on an explicit statement in the TRM.

### Bit length without a loop, for every backend (2026-12-09)

The decomposition above found that `one_block_fill` spent ~72 cycles per call on an 8-iteration loop of 64-bit
shifts that writes the 8-byte bit length of the message. Since `inl ≤ 55`, the bit length `8 · (64 + inl)` is below
2^16, so the function now writes the last two bytes directly and zeroes the rest with the `memset` that already
pads the block. This is the default for every backend with the one-block path; nothing else changed.

Checks: on the Mac, selftest and, with both `sw-1b` and `sw-1b-cont`, the ACVP files sigVer FIPS205 and tr1,
sigGen FIPS205 (byte-identical signatures), keyGen FIPS205 and keyGen tr1 for 128-24 (16 threads), all
`total_fail=0` (sigGen tr1, signing with 128-24, was not run: it takes hours on the Mac). On the board: `results/esp32c3_supermini_fill_{Os,O2}.txt`, seven backends, 105/105 checks
passed in both series, `blocks_vs_mac=match`; the cross-check build gives `CROSSCHECK hw-ll-2 compared=777132
mismatches=0` (`results/esp32c3_supermini_fill_xcheck_O2.txt`).

| Set | backend | `-Os`: before → after (ms) | `-O2`: before → after (ms) |
|---|---|---|---|
| 128s | `hw-direct-1b` | 18.78 → 15.98 (−14.9 %) | 16.63 → 15.69 (−5.6 %) |
| 128s | `hw-ll-1b` | 17.49 → 15.35 (−12.3 %) | 14.40 → 13.46 (−6.5 %) |
| 128s | **`hw-ll-2`** | 11.95 → **11.60** (−3.0 %) | 10.15 → **9.97** (−1.8 %) |
| 128s | `sw-1b` | 98.27 → 95.50 (−2.8 %) | 93.32 → 92.35 (−1.0 %) |
| 128f | `hw-direct-1b` | 54.21 → 46.15 (−14.9 %) | 47.98 → 45.30 (−5.6 %) |
| 128f | `hw-ll-1b` | 50.48 → 44.30 (−12.3 %) | 41.55 → 38.85 (−6.5 %) |
| 128f | **`hw-ll-2`** | 33.29 → **32.87** (−1.2 %) | 28.51 → **28.22** (−1.0 %) |
| 128-24 | `hw-direct-1b` | 2.76 → 2.37 (−14.1 %) | 2.45 → 2.32 (−5.4 %) |
| 128-24 | `hw-ll-1b` | 2.59 → 2.29 (−11.6 %) | 2.15 → 2.02 (−6.2 %) |
| 128-24 | **`hw-ll-2`** | 2.35 → **2.03** (−13.6 %) | 1.88 → **1.78** (−5.7 %) |

"Before" is `results/esp32c3_supermini_ll2_{Os,O2}.txt` (commit `e84a55b`). The backends without the one-block
path serve as a control: `hw-mbedtls` and `sw` moved by at most 0.1 %, `hw-direct` by +0.3–0.7 %. At `-Os` the
gain is about twice that at `-O2` (not examined further; at `-O2` the loop was not unrolled either). `hw-ll-2` gains least on 128s and
128f because most of its calls are chain continuations, where the compiler had already folded the loop into
constants; on 128-24 few calls are continuations, so it gains like `hw-ll-1b`. Stack use changed by at most
120 bytes; the largest is 3052 B (`hw-mbedtls`, 128s, `-Os`). The tables in the sections above keep the numbers
of the commits they name.

### F, H and PRF inlined with constant lengths (2026-12-09)

After the loop was gone, the remaining part of the code-path step was the call into the generic `thash()`. The
one-block path is now an always-inlined `thash_1b()`, and `slh_F`, `slh_H` (internally `slh_H_in`; the exported
`slh_H` is a wrapper for the Mac tools) and `slh_PRF` are inlined at every call site. With `one_block` they
assemble the block with constant lengths in place; without it they call `thash()` directly, as before. The
chain continuation is the same `thash_1b()` with `one_block_cont`.

A first version inlined only `thash_1b()` into non-inlined `slh_F`/`slh_H`/`slh_PRF`. That gave backends without
`one_block` an extra call level and made `hw-mbedtls`, `hw-direct` and `sw` 0.4–1.4 % slower at `-O2`
(`results/esp32c3_supermini_fh_firsttry_O2.txt`), so the three functions are now always inlined.

Checks: on the Mac, selftest and, with both `sw-1b` and `sw-1b-cont`, the ACVP files sigVer FIPS205 and tr1,
sigGen FIPS205 (byte-identical signatures), keyGen FIPS205 and keyGen tr1 for 128-24 (16 threads), plus sigVer
and sigGen FIPS205 with `sw` (the path without `one_block`), all `total_fail=0`. On the board: `results/esp32c3_supermini_fh_{Os,O2}.txt`, 105/105 checks in both
series, `blocks_vs_mac=match`; `CROSSCHECK hw-ll-2 compared=777132 mismatches=0`
(`results/esp32c3_supermini_fh_xcheck_O2.txt`).

| Set | backend | `-Os` (ms): `e84a55b` → loop removed → **inlined** | `-O2` (ms): `e84a55b` → loop removed → **inlined** |
|---|---|---|---|
| 128s | `hw-direct-1b` | 18.78 → 15.98 → **14.76** | 16.63 → 15.69 → **14.32** |
| 128s | `hw-ll-1b` | 17.49 → 15.35 → **13.50** | 14.40 → 13.46 → **12.09** |
| 128s | `hw-ll-2` | 11.95 → 11.60 → **11.12** | 10.15 → 9.97 → **9.47** |
| 128f | `hw-direct-1b` | 54.21 → 46.15 → **42.59** | 47.98 → 45.30 → **41.75** |
| 128f | `hw-ll-1b` | 50.48 → 44.30 → **38.94** | 41.55 → 38.85 → **35.30** |
| 128f | `hw-ll-2` | 33.29 → 32.87 → **31.57** | 28.51 → 28.22 → **27.38** |
| 128-24 | `hw-direct-1b` | 2.76 → 2.37 → **2.21** | 2.45 → 2.32 → **1.97** |
| 128-24 | `hw-ll-1b` | 2.59 → 2.29 → **2.04** | 2.15 → 2.02 → **1.67** |
| 128-24 | `hw-ll-2` | 2.35 → 2.03 → **1.92** | 1.88 → 1.78 → **1.46** |

At `-O2` inlining saves ~100 cycles per hash call on 128s and 128f and ~190 on 128-24 for the backends that do not
use continuations (`hw-direct-1b`, `hw-ll-1b`, `sw-1b`); 128-24 has a larger share of H calls, whose two inputs
were copied with run-time lengths before (not broken down further). Control backends against the previous build:
`hw-mbedtls` and `sw` within 0.15 %, `hw-direct` within 0.65 %. Stack use went down for the one-block backends
(e.g. `hw-ll-1b`, 128s, `-O2`: 2728 → 2472 B, no `slh_hash_ctx` frame in the hot path) and stays at most 3012 B
for any backend. The whole image grew by 972 B at `-O2` and 692 B at `-Os` (`arduino-cli` "Sketch uses").

The `hw-ll-2` cross-check, the register property it relies on and the caveat about production firmware are
unchanged (see above). Against the 45.7 ms of `hw-mbedtls`, 128s now verifies in 9.47 ms with `hw-ll-2` (4.8×)
and in 12.09 ms with `hw-ll-1b`, which uses only documented register behaviour (3.8×).

### Multi-block hashes on the register helpers too (2026-12-09)

Until now `hw-ll-1b` and `hw-ll-2` took only the one-block path through `hal/sha_ll.h`; the multi-block hashes
(`H_msg` with MGF1, the WOTS+ and FORS public-key compression `T`, `PRF_msg` is not used in verification) still
went through `hwd_update`/`hwd_final`, i.e. `esp_sha_write_digest_state`, `esp_sha_block` and
`esp_sha_read_digest_state`. They now have their own `hwll_update`/`hwll_final`: the same buffering code
(`hwx_update`/`hwx_final`, always inlined, shared with `hw-direct`) with a block function `hwll_block` that writes
the state (from the second block on), fills the text registers, starts or continues, waits and reads the state
with the inline helpers. In both images (`-O2`, `-Os`) the disassembly has no call to an `esp_sha_*` function
from any `hw-ll` function; ESP-IDF remains only in `slh_hash_hwdirect_begin`/`_end` (lock and clock of the
peripheral, `esp_sha_set_mode`) around the whole verification. This is the prerequisite for running the verifier
where the ESP-IDF SHA component is not linked, e.g. in a bootloader; `begin`/`end` would then be replaced by
`sha_ll_enable_bus_clock`/`sha_ll_reset_register` (not done, not measured).

Checks on the board: `results/esp32c3_supermini_multiblock_{O2,Os}.txt`, 105/105 checks in both series,
`blocks_vs_mac=match` for every set and backend (so the number of compressions is unchanged); with
`-DSLH_HW_CROSSCHECK` 106/106 and `CROSSCHECK hw-ll-2 compared=777132 mismatches=0`
(`results/esp32c3_supermini_multiblock_xcheck_O2.txt`). The cross-check covers the one-block results; a wrong
multi-block digest would turn the valid vectors invalid, and they all verify. On the Mac nothing changed (the
new code is ESP32-only); selftest passed.

Time is not the point of this step: 79 of the 2214 compressions of 128s are in multi-block hashes (10 calls: seven
WOTS+ `T`, one FORS `T`, two for `H_msg`; counted with `-DSLH_LL_DECOMP`).
`hw-ll-2`, 128s: 9.47 → 9.39 ms at `-O2`, 11.12 → 11.01 ms at `-Os` (−0.9 % / −1.0 %, 170–220 cycles per
multi-block compression if all of it is this change); 128-24, where `T` over 68 chains is a larger share: −1.8 %
/ −2.5 %. These are at the size of the layout effect (next section): the control backends moved by up to 0.8 %
(`hw-direct`, whose code went through the same refactoring), `hw-mbedtls` and `sw` by at most 0.1 %. The image
is 341 910 B at `-O2` and 336 358 B at `-Os`.

#### H_msg at other lengths (2026-12-09)

The built-in vectors all have a 32-byte message and an empty context, so on the board the inner hash of `H_msg`,
SHA-256(R ‖ PK.seed ‖ PK.root ‖ M′) with M′ = 0x00 ‖ |ctx| ‖ ctx ‖ M, always had L = 82 bytes, and the padding
always fell in the same place; on the Mac the register path does not run at all. A firmware image check will
use a context (19 bytes for a name like `vendor-fw-v1-sha256`). `tools/gen_lengths.c` signs 14 messages with key A
of 128s (pure, deterministic) and verifies each on the Mac with `sw`, `sw-1b` and `commoncrypto` (Apple's SHA-256,
independent of ours) before writing `esp32/slh_verify_bench/length_vectors.h`. The sketch built with
`-DSLH_LENGTH_CHECK` runs only these cases, with every backend: the valid signature must be accepted with the
compression count of the Mac, and a flipped last byte of the context and of the message must be rejected.

| L = 50 + ctx + msg | ctx / msg (bytes) | L mod 64 | inner blocks | why |
|---|---|---|---|---|
| 101 | 19 / 32 | 37 | 2 | firmware digest with context |
| 50 | 0 / 0 | 50 | 1 | empty message |
| 55, 56, 64 | 0 / 5, 6, 14 | 55, 56, 0 | 1, 2, 2 | padding fits / needs a block / full block |
| 128 | 0 / 78 | 0 | 3 | two full blocks |
| 183, 184, 192 | 19 / 114, 115, 123 | 55, 56, 0 | 3, 4, 4 | the same boundaries past two blocks |
| 114 | 14 / 50 | 50 | 2 | context ends at offset 64 |
| 305, 384 | 255 / 0, 79 | 49, 0 | 5, 7 | longest context |
| 1057, 4088 | 7 / 1000, 0 / 4038 | 33, 56 | 17, 65 | long messages |

Result: `results/esp32c3_supermini_lengths_xcheck_O2.txt` (`-O2` with `-DSLH_HW_CROSSCHECK`, 99/99: 98 case
checks + `CROSSCHECK hw-ll-2 compared=143830 mismatches=0`) and `results/esp32c3_supermini_lengths_Os.txt`
(`-Os`, 98/98). Every backend, `hw-ll-1b` and `hw-ll-2` included, accepts all 14 signatures with
`blocks_vs_mac=match` and rejects every flipped context and message. The default build is unaffected by the
check code (same image size at `-O2` and `-Os`).

### Same code, different binary: layout sensitivity (2026-12-09)

The `-O2` numbers of the code published here (`results/esp32c3_supermini_stack_O2.txt`) are 0.8 % lower than
those of the paper's run (`results/esp32c3_supermini_1b_O2.txt`), while the library sources are byte-identical; the
only difference is the stack measurement added to the sketch. To see whether this comes from the flash cache or
from instruction alignment, the published sketch was rebuilt today unchanged and, at `-Os`, in two annotated
variants (`tools/layout_annotate.py`, `-fno-toplevel-reorder`): all verifier code in flash or all in IRAM
(`.iram1`), each with a pad of 0, 2, 4, 8, 16 or 32 bytes in front of `slh_dsa.c`. The pad shifts every function
behind it by that many bytes (checked with `nm`). Raw output: `results/esp32c3_supermini_layout.txt`
(21 builds with the alignment-flag series below, all checks passed in each).

| 128s, valid signature, `-Os` (ms) | `hw-mbedtls` | `hw-direct` | `hw-direct-1b` | `sw-1b` |
|---|---|---|---|---|
| paper run (`0c809f3`) | 46.705 | — | 18.612 | — |
| published code, 2026-12-08 (`492d8bd`) | 46.738 | — | 18.589 | — |
| published code, rebuilt today | 46.738 | 24.487 | 18.589 | 98.119 |
| flash, pad 0 / 4 / 8 / 16 / 32 | 46.711 | 24.459 | 18.505–18.506 | 98.026–98.027 |
| flash, pad 2 | 46.771 | 24.664 | 18.657 | 98.137 |
| IRAM, pad 0 / 16 / 32 | 47.049 | 24.503–24.504 | 18.573–18.574 | 98.180 |
| IRAM, pad 2 | 46.944 | 24.676 | 18.642 | 98.258 |
| IRAM, pad 4 | 46.831 | 24.569 | 18.479 | 98.071 |
| IRAM, pad 8 | 46.857 | 24.509 | 18.520 | 98.141 |

- **The same binary gives the same number.** The rebuild of the published code matches the run of 2026-12-08 to
  0.001 ms for every set and backend at both levels; within a run, min and max of the ten iterations differ by
  at most 0.4 %.
- **The answer for `hw-direct-1b` at `-Os`:** 18.589 ms against 18.61 ms in the paper (−0.12 %). At `-O2`:
  16.492 ms against 16.62 ms (−0.76 %); 128f 47.56 against 47.91, 128-24 2.437 against 2.464 (−1.1 %). The
  verifier code is unchanged; the binary around it is not.
- **Alignment, not the flash cache.** In flash only an odd number of half-words matters: pads of 4, 8, 16 and 32
  bytes, which move the code across cache lines, give the same time as pad 0 to 0.001 ms; a pad of 2 bytes
  costs 0.8 % for `hw-direct-1b`. With RVC, 32-bit instructions can start on any half-word, and a pad of 2 bytes
  changes which of them straddle a 4-byte boundary. Moving the code to IRAM does not remove the spread
  (18.479–18.642 ms, the same 0.9 %) and does not make it faster; there the time repeats with a period of
  16 bytes (pads 0, 16, 32 identical).
- **Alignment flags help at `-O2` and do nothing at `-Os`.** With `-falign-functions=4` every function starts
  on a 4-byte boundary, so code added elsewhere no longer changes the alignment inside the verifier. Rebuilt with
  that flag, the paper's sketch (`0c809f3`) and the published one give the same time for `hw-direct-1b` and
  `sw-1b` within 0.1 % (0.01 % for 128s), where without it they differ by 0.8 %:

  | `-O2`, valid signature (ms) | 128s `hw-direct-1b` | 128f `hw-direct-1b` | 128-24 `hw-direct-1b` | 128s `hw-direct` | 128s `sw-1b` |
  |---|---|---|---|---|---|
  | paper sketch, rebuilt today | 16.619 | 47.912 | 2.464 | 21.525 | 92.565 |
  | published sketch | 16.491 | 47.557 | 2.437 | 21.327 | 93.179 |
  | paper sketch, `-falign-functions=4` | 16.579 | 47.795 | 2.456 | 21.326 | 92.565 |
  | published sketch, `-falign-functions=4` | 16.577 | 47.796 | 2.454 | 21.274 | 92.567 |

  `hw-direct` keeps a 0.24 % gap, probably because it spends more of its time in the precompiled ESP-IDF driver,
  which the flag does not touch (not checked). The rebuild of the paper's sketch reproduces the paper's 16.618 ms (16.619). At `-Os` GCC
  ignores the flag: the function addresses in the image are the same as without it, not 4-byte aligned, and the
  pad series gives the same times to 0.001 ms with `-falign-functions=4` in flash (pads 0 and 2) and
  `-falign-functions=16` in IRAM (pads 0 and 4). The alignment makes the number reproducible, not faster:
  16.58 ms sits between the two unaligned builds.
- **The microbenchmark is more sensitive, and alignment fixes it at `-O2`.** Its loops are short, so one
  misaligned instruction weighs more: at `-Os` the same `hw_ll_read8` loop gives 559.2 cycles in one build and
  654.0 in another (+17 %), and both numbers repeat exactly when the same sketch is rebuilt. With
  `-O2 -falign-functions=4`, four versions of the sketch (`490c1c0`, the paper's Table 4, to `44318fe`) agree
  within 0.3 % on every path that runs our code or the driver: `hw_direct` 712.1–712.5, `mbedtls_thash`
  3025.7–3026.8, `sw_thash` 6534.1–6535.1, `sw_compress` 6021.7–6023.6, `hw_ll_read8` 539.0–539.7, `hw_ll_read4`
  483.1–483.2. The paper's sketch rebuilt without the flag reproduces its Table 4 (`-O2`: 150.3 / 712.0 / 3026.8 /
  6582.4 / 6072.7 against 150.3 / 713.2 / 3027.0 / 6583.1 / 6072.7; `-Os` within 0.01 %). The exception is
  `mbedtls_bulk`, one mbedTLS call over 16 KiB: 143.1–151.2 cycles per block with the flag and 143.1–163.5 over
  all builds. It goes through the driver's DMA path, which probably explains why the alignment of our code does not
  fix it (not checked further). The
  "~150 cycles per compression" of the paper is therefore 143–164, and the derived "~560 cycles of state
  transfer" (712 − 150) is 549–569. Raw output: `results/esp32c3_sha_overhead_align.txt` (8 builds, all checks
  passed).
- **Consequence for the numbers here and in the paper:** differences under about 1 % between two builds are not
  evidence of a code change, and every comparison in this README between builds should be read with that margin.
  Most steps reported above are several times larger. Three are not: removing the bit-length loop saved `hw-ll-2`
  1.0 % (128f, `-O2`), 1.3 % (128f, `-Os`) and 1.8 % (128s, `-O2`); for these the end-to-end time alone does not
  separate the code change from the layout, and the evidence is the per-call cycle count of `tools/decomp.py`.
  The control backends (`hw-mbedtls`, `sw`) show how much the layout moved in each series.

### Whole WOTS+ chains in the register loop: `hw-ll-3` (2026-12-10)

After `hw-ll-2` a chain step still went through the generic one-block path: `one_block_fill` rebuilt the whole
64-byte block in memory (ADRS, input, padding, length), the backend was called through a function pointer, and
the 16-byte output was copied back before the next step built its block again. The new optional backend op
`chain` (`slh_hash.h`) takes a whole chain: `chain()` in `slh_dsa.c` builds the block of the first step once, and
the backend derives every later step from the previous output alone. With `w <= 16` the hash address stays
below 2^16, so a step changes only bytes 20..39, i.e. words 5..9, and those words are the previous output
shifted by two bytes (`slh_chain_words`: the input starts at byte 22). `hw-ll-3` = `hw-ll-2` plus this op: per
step it writes the 8 state words and words 5..9 straight from registers, starts, waits, and reads 4 state
words; nothing is rebuilt in memory. It relies on `SHA_M_n_REG` keeping their content, like `hw-ll-2`.

Checks: on the Mac the test backend `sw-1b-chain` (the portable compression through the same op and the same
`slh_chain_words`) passes ACVP sigVer FIPS205 and tr1 and keyGen FIPS205 and tr1 (128-24 included), all
`total_fail=0`. On the board 120/120 checks with `blocks_vs_mac=match`, and a cross-check build compares every
hardware result of `hw-ll-2` and `hw-ll-3` with the portable compression, now counted per backend:
`hw-ll-3` 94105 (128s) + 273603 (128f) + 12254 (128-24) compressions, 0 mismatches, the same counts as
`hw-ll-2` (`results/esp32c3_supermini_chain_xcheck_O2.txt`; the total 777132 printed by earlier cross-check
runs was likewise the sum over two backends that share the one-block path). Timing:
`results/esp32c3_supermini_chain_O2.txt`; `-Os`: see the four-board section below.

| Set | `hw-mbedtls` (ms) | `hw-ll-2` (ms) | **`hw-ll-3`** (ms) | `hw-ll-3` cycles per compression | vs mbedTLS |
|---|---|---|---|---|---|
| 128s | 45.69 | 9.42 | **5.81** | 420 | 7.9× |
| 128f | 131.86 | 27.23 | **15.99** | 399 | 8.2× |
| 128-24 | 6.48 | 1.44 | **1.32** | 668 | 4.9× |

128-24 gains least: with `lg_w = 2` its chains are at most 3 steps long and FORS (k = 6, a = 24) dominates. Stack
of `hw-ll-3`: 2476–2608 B (less than `hw-ll-2`, no 64-byte block per step).

### Four boards (2026-12-12)

Until now every on-board number came from one board. Four ESP32-C3 Super Mini boards (the measurement board and
three spares; which port is the old measurement board was not recorded) were flashed with the same three images
built from `8f2623b`, unchanged: `-O2`, `-O2 -DSLH_HW_CROSSCHECK`, and `-Os`. `esptool chip-id` reports chip
revision v0.4 on all four (QFN32, 4 MB XMC embedded flash), so this tests unit-to-unit variation, not other chip
revisions: whether `SHA_M_n_REG` keep their content on other revisions, which `hw-ll-2` and `hw-ll-3` rely on,
is still untested.

- **Correctness.** Every board passes 120/120 checks in the `-O2` and `-Os` runs, with the same SHA-256 block
  counts in every row. In the cross-check build the per-backend `XCHECK` lines of all four boards are identical
  to the 2026-12-10 reference (94105 / 273603 / 12254 compressions per backend for 128s / 128f / 128-24,
  0 mismatches). Their `CROSSCHECK` total is 1554264 = 2 × 777132: the counter is not reset between runs and the
  saved run is the second since boot.
- **Timing.** At `-O2` no row differs from the one-board reference (`results/esp32c3_supermini_chain_O2.txt`) by
  more than 0.094 %; the largest spread between the boards is 0.098 % (all in 128s `hw-ll-3`). At `-Os` the
  spread is at most 0.07 % except one row at 0.30 % (128-24 `sig_byte_flipped`, `hw-ll-1b`, board 3).
- **`hw-ll-3` at `-Os`** (the open item above), the same on the four boards to within 0.07 %:

| Set | `hw-mbedtls` (ms) | `hw-ll-2` (ms) | **`hw-ll-3`** (ms) | `hw-ll-3` cycles per compression | vs mbedTLS |
|---|---|---|---|---|---|
| 128s | 46.86 | 10.95 | **7.45** | 538 | 6.3× |
| 128f | 135.18 | 31.16 | **20.23** | 505 | 6.7× |
| 128-24 | 6.68 | 1.87 | **1.76** | 886 | 3.8× |

Raw output: `results/esp32c3_4boards_b{1..4}_chain_{O2,xcheck_O2,Os}.txt`.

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

## Post-quantum signed OTA demo (2026-12-09; on the board since 2026-12-10)

`esp32/slh_ota_demo/` is a minimal over-the-air update for the ESP32-C3 that switches to a new image only if an
SLH-DSA-SHA2-128s signature checks out. It follows the scheme worked out for a lock's firmware: the signature
covers `version ‖ SHA-256(image)` under the context `slh-ota-demo-v1-sha256` (pure SLH-DSA, so any FIPS 205
library can produce it); the parameter set comes only from the public key compiled into the running firmware,
never from the package; a monotonic version in NVS blocks rollback; the key is rotated by an image that carries
the new key and is signed with the old one.

**What it does not protect.** The verifier lives in the updatable application: it protects the update channel,
not the boot. Without Secure Boot and flash encryption (not used here) and with the ROM download mode open, anyone
with the USB port flashes any image with `esptool` and erases the NVS counter; the demo uses USB serial only as a
stand-in for a remote channel. A product needs Secure Boot v2, flash encryption and the download mode disabled
(eFuses, irreversible), with this check on top for the channel.

On the board, in this order: package framing (lengths checked by subtraction after a bound, so nothing wraps on
the 32-bit target) → the image is written with `esp_ota_write` into the inactive OTA partition → it is **read back
from flash**, and both SHA-256 and the version tag are taken from those bytes, i.e. from what would boot, not from
the serial stream → signature (`hw-ll-1b` backend) → the image's own version tag (`fw_tag.h`) must equal the
signed version → version > largest accepted → `esp_ota_end` (image check) → `esp_ota_set_boot_partition` → NVS →
reboot. Any failure aborts the update, leaves the running firmware and the boot partition untouched, and erases
the first sector of the written partition so that no unapproved image stays bootable there.

The version tag is a random 16-byte magic, the version and its complement, compiled into every image. The firmware
looks for the magic of its own tag object, so the magic occurs exactly once in an image; receiver and signer both
require exactly one tag. `ota_sign sign` refuses an image whose tag is missing or differs from the version it is
asked to sign (`--allow-version-mismatch` exists only to build the test package for the device's refusal).

Package: `"SLHOTA01" | version u32 | image_len u32 | sig_len u32 | signature | image` (big-endian).
`tools/ota_sign.c` generates keys (`keys/`, not committed; the directory is created 0700, secret keys 0600 and
never over an existing file), writes the public-key header (`esp32/slh_ota_demo/ota_keys.h`) and signs packages,
verifying each with `sw` and CommonCrypto before writing. `tools/ota_demo_run.sh <work_dir> [<port>]` builds
v1–v4, prepares the packages and, with a port, erases the flash, flashes v1 and runs 14 steps: valid update;
flipped image byte; flipped signature byte; key B not yet trusted; signature of another image; an image of v2
validly signed as v3; older version with a valid signature; the same version again; bad magic; truncated package;
signature length of another parameter set; key rotation to B; old key A rejected after rotation; update signed
with B.

Board run (ESP32-C3 Super Mini, 2026-12-10, `-O2`): **14 of 14 steps as expected**; reading the 323 KB image back
and hashing it takes 61 ms, the signature check 10.8–12.5 ms (`hw-ll-1b`, 1944–2259 compressions); the board ends
on v4 with key B. Raw log: `results/esp32c3_supermini_ota_demo_O2.txt`. The first run on the board lost bytes:
the Arduino core's USB serial (`HWCDC`) queues only 256 received bytes by default and drops the rest of a USB
packet once the queue is full, with no flow control towards the host. The sketch sets the queue to two chunks
(`Serial.setRxBufferSize`) before `Serial.begin`.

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

### Paper v2 measurements (2026-12-12)

The numbers of version 2 of the paper (ePrint 2026/3265) come from this commit's code, unchanged since
`8f2623b`, on the same four boards (labelled P1..P4 in plug-in order; all chip revision v0.4):

- `results/esp32c3_v2_P{1..4}_verify_O2af4.txt`: full verification, `-O2 -falign-functions=4`, 120/120 checks on
  each board; the boards agree within 0.091 %. Aligned and unaligned `-O2` builds differ by at most 0.4 %
  (`hw-ll-3` 128s 5.83 vs 5.81 ms).
- `-Os` full verification: `results/esp32c3_4boards_b{1..4}_chain_Os.txt` (GCC ignores the alignment flag at `-Os`).
- `results/esp32c3_v2_P{1..4}_sha_overhead_{O2af4,Os}.txt`: microbenchmark, all checks passed; the boards differ
  by at most 4.3 cycles per path; the `text_retention` test (message registers keep the block) passes on all four.
- `results/esp32c3_v2_P{1..4}_lengths_xcheck_O2af4.txt`: the 14 H_msg length cases with every backend,
  `hw-ll-3` included (113/113 per board), and `CROSSCHECK hw-ll-2+hw-ll-3 compared=287660 mismatches=0` on each.

The paper's tables are generated from these files by `tables.py` in the paper's sources, not typed by hand.

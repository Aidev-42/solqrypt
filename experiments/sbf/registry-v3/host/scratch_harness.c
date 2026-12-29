/*
 * M5.6 host harness for precompute_v3.c (and, for comparison, the M5.4.1 precompute.c).
 * Built for x86-64 with AddressSanitizer and UndefinedBehaviorSanitizer by
 * run_host_tests.py; never part of a program build.
 *
 * stdin: one input per line, "<pk hex> <message hex> <signature hex>".
 * stdout: one line per input, "<derive status> <verify result>".
 *
 * Every buffer is a separate heap allocation of exactly the size the contract allows, so
 * AddressSanitizer reports any access outside it. For precompute_v3.c (SQK_V3) each input
 * additionally runs:
 *   - with a 32-byte aligned scratch of exactly sizeof(struct sqk_verify_scratch) bytes;
 *   - with a 32 KiB scratch whose content is 0x5a inside the struct and 0xa5 after it,
 *     checking afterwards that the struct is zeroized and the guard bytes are untouched
 *     (the same check as the on-chain guard build);
 * and, once, the rejected cases: NULL, one byte too small, misaligned by 1..31 bytes, each
 * of which must return SQK_BAD_ARGUMENT without writing.
 *
 * --sanitizer-control writes one byte past an exact-size allocation; the sanitizer must abort.
 */
#include SQK_UNIT
#include <stdio.h>
#include <stdlib.h>

static int hexval(int c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

static uint8_t *read_hex(const char *text, size_t expected)
{
  size_t i;
  uint8_t *out;
  if (strlen(text) != 2 * expected) return NULL;
  out = malloc(expected);
  for (i = 0; i < expected; i++)
  {
    int hi = hexval(text[2 * i]), lo = hexval(text[2 * i + 1]);
    if (hi < 0 || lo < 0) { free(out); return NULL; }
    out[i] = (uint8_t)(hi * 16 + lo);
  }
  return out;
}

static void fail(const char *what)
{
  fprintf(stderr, "HARNESS FAILURE: %s\n", what);
  exit(2);
}

/* Derived region through the 37 tasks, each written into its own exact-size buffer. */
static int derive_region(const uint8_t *pk, uint8_t *region)
{
  uint32_t task;
  for (task = 0; task < SQK_TASKS; task++)
  {
    uint32_t len = task == 0 ? SQK_TR_BYTES : SQK_POLY_BYTES;
    size_t offset = task == 0 ? SQK_REGION_TR
                    : task <= SQK_K ? SQK_REGION_T1HAT + (task - 1) * SQK_POLY_BYTES
                                    : SQK_REGION_AHAT + (task - 1 - SQK_K) * SQK_POLY_BYTES;
    uint8_t *out = malloc(len);
    int32_t r = sqk_derive(task, pk, out, len);
    if (r != SQK_OK) { free(out); return r; }
    memcpy(region + offset, out, len);
    free(out);
  }
  return SQK_OK;
}

#ifdef SQK_V3
#define SCRATCH_BYTES (sizeof(struct sqk_verify_scratch))
#define HEAP_BYTES 32768

static int32_t verify_exact(const uint8_t *region, const uint8_t *m, const uint8_t *sig)
{
  uint8_t *scratch = aligned_alloc(32, SCRATCH_BYTES);
  int32_t r = sqk_verify(region, m, sig, scratch, (uint32_t)SCRATCH_BYTES);
  size_t k;
  for (k = 0; k < SCRATCH_BYTES; k++)
    if (scratch[k] != 0) fail("scratch not zeroized");
  free(scratch);
  return r;
}

static int32_t verify_guarded(const uint8_t *region, const uint8_t *m, const uint8_t *sig)
{
  uint8_t *heap = aligned_alloc(32, HEAP_BYTES);
  size_t k;
  int32_t r;
  memset(heap, 0x5a, SCRATCH_BYTES);
  memset(heap + SCRATCH_BYTES, 0xa5, HEAP_BYTES - SCRATCH_BYTES);
  r = sqk_verify(region, m, sig, heap, HEAP_BYTES);
  for (k = 0; k < SCRATCH_BYTES; k++)
    if (heap[k] != 0) fail("guarded scratch not zeroized");
  for (k = SCRATCH_BYTES; k < HEAP_BYTES; k++)
    if (heap[k] != 0xa5) fail("guard bytes modified");
  free(heap);
  return r;
}

static void rejected_arguments(const uint8_t *region, const uint8_t *m, const uint8_t *sig)
{
  uint8_t *big = aligned_alloc(32, SCRATCH_BYTES + 64);
  unsigned int shift;
  size_t k;
  memset(big, 0x77, SCRATCH_BYTES + 64);
  if (sqk_verify(region, m, sig, NULL, (uint32_t)SCRATCH_BYTES) != SQK_BAD_ARGUMENT) fail("NULL accepted");
  if (sqk_verify(region, m, sig, big, (uint32_t)SCRATCH_BYTES - 1) != SQK_BAD_ARGUMENT) fail("short accepted");
  for (shift = 1; shift < 32; shift++)
    if (sqk_verify(region, m, sig, big + shift, (uint32_t)SCRATCH_BYTES) != SQK_BAD_ARGUMENT)
      fail("misaligned accepted");
  for (k = 0; k < SCRATCH_BYTES + 64; k++)
    if (big[k] != 0x77) fail("rejected call wrote memory");
  free(big);
  printf("# rejected arguments: NULL, short by 1, misaligned by 1..31: all SQK_BAD_ARGUMENT, no writes\n");
  printf("# scratch bytes %zu, alignment %zu\n", (size_t)SCRATCH_BYTES, (size_t)_Alignof(struct sqk_verify_scratch));
}
#endif

/* AddressSanitizer negative control (UBSan disabled here so ASan reports the access). */
__attribute__((no_sanitize_undefined, noinline)) static void sanitizer_control(void)
{
  volatile uint8_t *scratch = aligned_alloc(32, 9216);
  scratch[9216] = 1;
  free((void *)scratch);
}

int main(int argc, char **argv)
{
  static char line[2 * (SQK_PK_BYTES + SQK_MSG_BYTES + 3309) + 16];
  int first = 1;
  if (argc > 1 && strcmp(argv[1], "--sanitizer-control") == 0)
  {
    /* Negative control: one write past an exact-size scratch allocation must abort. */
    sanitizer_control();
    return 0;
  }
  while (fgets(line, sizeof line, stdin))
  {
    char *pk_hex = strtok(line, " \n"), *m_hex = strtok(NULL, " \n"), *sig_hex = strtok(NULL, " \n");
    uint8_t *pk, *m, *sig, *region;
    int32_t d, v;
    if (!pk_hex || !m_hex || !sig_hex) fail("malformed input line");
    pk = read_hex(pk_hex, SQK_PK_BYTES);
    m = read_hex(m_hex, SQK_MSG_BYTES);
    sig = read_hex(sig_hex, 3309);
    if (!pk || !m || !sig) fail("bad hex");
    region = malloc(SQK_REGION_BYTES);
    d = derive_region(pk, region);
    if (d != SQK_OK)
    {
      printf("%d none\n", d);
    }
    else
    {
#ifdef SQK_V3
      int32_t g;
      if (first) { rejected_arguments(region, m, sig); first = 0; }
      v = verify_exact(region, m, sig);
      g = verify_guarded(region, m, sig);
      if (g != v) fail("guarded and exact results differ");
#else
      (void)first;
      v = sqk_verify(region, m, sig);
#endif
      printf("%d %d\n", d, v);
    }
    free(region); free(pk); free(m); free(sig);
  }
  return 0;
}

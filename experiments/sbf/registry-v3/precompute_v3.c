/*
 * M5.6 sBPF v3 variant of experiments/sbf/precompute/precompute.c (M5.4.1). Experimental;
 * Devnet use only after explicit approval; never Mainnet.
 *
 * sBPF v3 has no dynamic stack frames: every function frame is limited to 4,096 bytes,
 * and the M5.4.1 sqk_verify needs about 10.7 KB. This file is precompute.c with exactly
 * one change: the five polynomial locals of sqk_verify (z, cp, w1, tmp, and cur or row)
 * live in a caller-provided scratch area (struct sqk_verify_scratch) instead of the
 * stack. The verification body is a verbatim copy of the M5.4.1 body: the five names are
 * mapped to the scratch members by macros that are defined only around that body, so
 * every statement, check and comparison is textually identical. sqk_derive and every
 * other line are unchanged. check-precompute-diff.sh proves both properties.
 *
 * Scratch contract (see PORT.md): at least sizeof(struct sqk_verify_scratch) bytes,
 * 32-byte aligned, exclusively owned by this call, no initial content required; it is
 * zeroized before return (the M5.4.1 cleanup sequence). Violations return
 * SQK_BAD_ARGUMENT before any memory is touched.
 *
 * Original M5.4.1 description:
 *
 * The library is included exactly as experiments/sbf/low.c includes it (same
 * configuration: SQ_SERIAL selects the candidate, otherwise the reference). low.c is not
 * modified. This unit provides:
 *
 *   sqk_derive  - one registration task: tr = H(pk), t1 hat row i = NTT(t1_i * 2^d), or
 *                 A hat entry (i, j) = RejNTTPoly(rho || j || i), using the library's own
 *                 functions, then range-checked and serialized as little-endian int32.
 *   sqk_verify  - a line-by-line copy of mld_sign_verify (empty context) and
 *                 mld_sign_verify_internal (externalmu = 0) of mldsa-native v2.1.0,
 *                 sign.c, in which only H(pk), ExpandA and the per-row
 *                 NTT(t1_i * 2^d) are replaced by loads of the precomputed values. Every
 *                 other step, check and comparison is the library's.
 *
 * Precomputed data never reaches a library function directly: account data is only
 * 8-byte aligned while mld_poly requires 32-byte alignment, so each polynomial is
 * copied (memcpy) into an aligned local and range-checked first.
 */
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#ifdef SQ_SERIAL
#define MLD_CONFIG_SERIAL_FIPS202_ONLY
#else
#define MLD_CONFIG_REDUCE_RAM
#endif
#define MLD_CONFIG_NAMESPACE_PREFIX sq
#include "mldsa_native.c"

/* The library undefines its internal size macros at the end of the unit. */
#define SQK_PK_BYTES 1952
#define SQK_MSG_BYTES 162
#define SQK_N 256
#define SQK_K 6
#define SQK_L 5
#define SQK_Q 8380417
#define SQK_NTT_BOUND (9 * ((5 * SQK_Q + 3) / 4)) /* MLD_NTT_BOUND */
#define SQK_CTILDE_BYTES 48
#define SQK_CRH_BYTES 64
#define SQK_TR_BYTES 64
#define SQK_SEED_BYTES 32
#define SQK_W1_PACKED_BYTES 128
#define SQK_Z_OFFSET 48
#define SQK_Z_BOUND (((int32_t)1 << 19) - 196) /* gamma1 - beta */
#define SQK_PRE_BYTES (2 + 255 + 11 + 64)      /* MLD_DOMAIN_SEPARATION_MAX_BYTES */
#define SQK_SEED_EXT_BYTES 64                  /* MLD_ALIGN_UP(MLDSA_SEEDBYTES + 2) */
#define SQK_POLY_BYTES (SQK_N * 4)
#define SQK_ALIGN __attribute__((aligned(32))) /* MLD_ALIGN in this configuration */

/* Layout of the derived region (lifecycle.rs: OFF_TR .. ACCOUNT_LEN). */
#define SQK_TASKS 37
#define SQK_REGION_TR 0
#define SQK_REGION_T1HAT SQK_TR_BYTES
#define SQK_REGION_AHAT (SQK_REGION_T1HAT + SQK_K * SQK_POLY_BYTES)
#define SQK_REGION_BYTES (SQK_REGION_AHAT + SQK_K * SQK_L * SQK_POLY_BYTES)

/* Results. Rust maps them; any value other than SQK_OK is a rejection. */
#define SQK_OK 0
#define SQK_INVALID_SIGNATURE (-6)
#define SQK_RANGE (-2)
#define SQK_BAD_ARGUMENT (-3)

_Static_assert(SQK_REGION_BYTES == 36928, "derived region size differs from lifecycle.rs");
_Static_assert(sizeof(mld_poly) == SQK_POLY_BYTES, "unexpected mld_poly layout");
_Static_assert(_Alignof(mld_poly) == 32, "unexpected mld_poly alignment");
_Static_assert(sizeof(mld_polyvecl) == SQK_L * sizeof(mld_poly), "unexpected mld_polyvecl layout");
_Static_assert(sizeof(int32_t) == 4, "int32_t must be 4 bytes");
/* Serialization is a byte copy of int32_t values: the target must be little-endian. */
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian target required");

/* Range of each precomputed polynomial (library postconditions, see poly.h). */
static int sqk_in_range(const mld_poly *p, int32_t low, int32_t high)
{
  unsigned int k;
  int ok = 1;
  for (k = 0; k < SQK_N; k++)
  {
    ok &= (p->coeffs[k] >= low) & (p->coeffs[k] < high);
  }
  return ok;
}

/* A hat entries: [0, q). t1 hat rows: (-NTT_BOUND, NTT_BOUND). */
static int sqk_ahat_ok(const mld_poly *p) { return sqk_in_range(p, 0, SQK_Q); }
static int sqk_t1hat_ok(const mld_poly *p)
{
  return sqk_in_range(p, -SQK_NTT_BOUND + 1, SQK_NTT_BOUND);
}

/* Copy one serialized polynomial from (possibly 8-byte aligned) memory into an aligned local. */
static void sqk_load(mld_poly *dst, const uint8_t *src) { memcpy(dst->coeffs, src, SQK_POLY_BYTES); }

/*
 * One registration task. pk: 1952 bytes. out: exactly the task's region length
 * (64 for task 0, 1024 otherwise). out must not overlap pk.
 */
int32_t sqk_derive(uint32_t task, const uint8_t *pk, uint8_t *out, uint32_t out_len)
{
  SQK_ALIGN mld_poly p;
  int32_t ret = SQK_OK;

  if (task >= SQK_TASKS || out_len != (task == 0 ? SQK_TR_BYTES : SQK_POLY_BYTES))
  {
    return SQK_BAD_ARGUMENT;
  }
  if (task == 0)
  {
    SQK_ALIGN uint8_t tr[SQK_TR_BYTES];
    /* tr = H(pk), exactly as mld_sign_verify_internal computes hpk. */
    mld_H(tr, SQK_TR_BYTES, pk, SQK_PK_BYTES, NULL, 0, NULL, 0);
    memcpy(out, tr, SQK_TR_BYTES);
    mld_zeroize(tr, sizeof(tr));
    return SQK_OK;
  }
  if (task <= SQK_K)
  {
    /* Same sequence as the row loop of mld_sign_verify_internal. */
    sq_unpack_pk_t1(&p, pk, task - 1);
    sq_poly_shiftl(&p);
    sq_poly_ntt(&p);
    if (!sqk_t1hat_ok(&p))
    {
      ret = SQK_RANGE;
    }
  }
  else
  {
    /* mld_polymat_expand_entry: seed = rho || column || row. */
    unsigned int entry = task - 1 - SQK_K;
    SQK_ALIGN uint8_t seed_ext[SQK_SEED_EXT_BYTES];
    memcpy(seed_ext, pk, SQK_SEED_BYTES);
    mld_polymat_expand_entry(&p, seed_ext, (uint8_t)(entry % SQK_L), (uint8_t)(entry / SQK_L));
    mld_zeroize(seed_ext, sizeof(seed_ext));
    if (!sqk_ahat_ok(&p))
    {
      ret = SQK_RANGE;
    }
  }
  if (ret == SQK_OK)
  {
    memcpy(out, p.coeffs, SQK_POLY_BYTES);
  }
  mld_zeroize(&p, sizeof(p));
  return ret;
}

/*
 * Verification with precomputed values. region: the 36,928-byte derived region of a
 * FINALIZED account (tr, t1 hat rows, A hat entries). m: the 162-byte intent. sig: 3309 bytes.
 */
/* BEGIN M5.6 SCRATCH */
#include <stddef.h>

/*
 * Scratch area of sqk_verify: the M5.4.1 polynomial locals, same types and alignment.
 * Offsets (bytes): z 0 (5 polynomials), cp 5120, w1 6144, tmp 7168, cur 8192 (or row
 * 8192, 5 polynomials, in the SQ_SERIAL configuration). No padding.
 */
struct sqk_verify_scratch
{
  mld_polyvecl z;
  mld_poly cp;
  mld_poly w1;
  mld_poly tmp;
#ifdef SQ_SERIAL
  mld_polyvecl row;
#else
  mld_poly cur;
#endif
};

/* Bytes reserved by the caller (registry-v3/program.rs: SCRATCH_LEN). */
#define SQK_VERIFY_SCRATCH_CAPACITY 16384
#define SQK_VERIFY_SCRATCH_ALIGN 32
/* Diagnostic results (guard builds only). */
#define SQK_GUARD_VIOLATION (-7)
#define SQK_SCRATCH_NOT_ZEROIZED (-8)

_Static_assert(offsetof(struct sqk_verify_scratch, z) == 0, "scratch layout");
_Static_assert(offsetof(struct sqk_verify_scratch, cp) == SQK_L * SQK_POLY_BYTES, "scratch layout");
_Static_assert(offsetof(struct sqk_verify_scratch, w1) == (SQK_L + 1) * SQK_POLY_BYTES, "scratch layout");
_Static_assert(offsetof(struct sqk_verify_scratch, tmp) == (SQK_L + 2) * SQK_POLY_BYTES, "scratch layout");
#ifdef SQ_SERIAL
_Static_assert(offsetof(struct sqk_verify_scratch, row) == (SQK_L + 3) * SQK_POLY_BYTES, "scratch layout");
_Static_assert(sizeof(struct sqk_verify_scratch) == (2 * SQK_L + 3) * SQK_POLY_BYTES, "scratch has padding");
#else
_Static_assert(offsetof(struct sqk_verify_scratch, cur) == (SQK_L + 3) * SQK_POLY_BYTES, "scratch layout");
_Static_assert(sizeof(struct sqk_verify_scratch) == (SQK_L + 4) * SQK_POLY_BYTES, "scratch has padding");
#endif
_Static_assert(sizeof(struct sqk_verify_scratch) <= SQK_VERIFY_SCRATCH_CAPACITY, "scratch exceeds reservation");
_Static_assert(_Alignof(struct sqk_verify_scratch) == SQK_VERIFY_SCRATCH_ALIGN, "scratch alignment");

/* The verbatim M5.4.1 body below refers to these five names. */
#define z (s->z)
#define cp (s->cp)
#define w1 (s->w1)
#define tmp (s->tmp)
#ifdef SQ_SERIAL
#define row (s->row)
#else
#define cur (s->cur)
#endif
static int32_t sqk_verify_body(struct sqk_verify_scratch *s, const uint8_t *region, const uint8_t *m,
                               const uint8_t *sig)
{
/* END M5.6 SCRATCH */
  int32_t ret;
  int cmp;
  unsigned int i;
  size_t pre_len;
  SQK_ALIGN uint8_t pre[SQK_PRE_BYTES];
  SQK_ALIGN uint8_t buf[SQK_K * SQK_W1_PACKED_BYTES];
  SQK_ALIGN uint8_t mu[SQK_CRH_BYTES];
  SQK_ALIGN uint8_t c[SQK_CTILDE_BYTES];
  SQK_ALIGN uint8_t c2[SQK_CTILDE_BYTES];

  /* mld_sign_verify: pure ML-DSA, empty context, no pre-hash. */
  pre_len = sq_prepare_domain_separation_prefix(pre, NULL, 0, NULL, 0, 0);
  if (pre_len == 0)
  {
    ret = SQK_BAD_ARGUMENT;
    goto cleanup;
  }

  /* mld_sign_verify_internal, externalmu = 0. */
  memcpy(c, sig, SQK_CTILDE_BYTES);
  sq_polyvecl_unpack_z(&z, sig + SQK_Z_OFFSET);
  if (sq_polyvecl_chknorm(&z, SQK_Z_BOUND))
  {
    ret = SQK_INVALID_SIGNATURE;
    goto cleanup;
  }

  /* mu = CRH(tr, pre, msg) with the precomputed tr = H(pk). */
  {
    SQK_ALIGN uint8_t hpk[SQK_TR_BYTES];
    memcpy(hpk, region + SQK_REGION_TR, SQK_TR_BYTES);
    mld_H(mu, SQK_CRH_BYTES, hpk, SQK_TR_BYTES, pre, pre_len, m, SQK_MSG_BYTES);
    mld_zeroize(hpk, sizeof(hpk));
  }

  sq_polyvecl_ntt(&z);
  /* mld_polyvec_matrix_expand is replaced by the precomputed A hat. */
  sq_poly_challenge(&cp, c);
  sq_poly_ntt(&cp);

  for (i = 0; i < SQK_K; i++)
  {
    const uint8_t *ahat_row = region + SQK_REGION_AHAT + i * SQK_L * SQK_POLY_BYTES;
#ifdef SQ_SERIAL
    /* mld_polyvec_matrix_pointwise_montgomery_row_eager. */
    {
      unsigned int l;
      for (l = 0; l < SQK_L; l++)
      {
        sqk_load(&row.vec[l], ahat_row + l * SQK_POLY_BYTES);
        if (!sqk_ahat_ok(&row.vec[l]))
        {
          ret = SQK_RANGE;
          goto cleanup;
        }
      }
      sq_polyvecl_pointwise_acc_montgomery(&w1, &row, &z);
    }
#else
    /* mld_polyvec_matrix_pointwise_montgomery_row_lazy, expansion replaced by loads. */
    {
      unsigned int l;
      sqk_load(&w1, ahat_row);
      if (!sqk_ahat_ok(&w1))
      {
        ret = SQK_RANGE;
        goto cleanup;
      }
      sq_poly_pointwise_montgomery(&w1, &z.vec[0]);
      for (l = 1; l < SQK_L; l++)
      {
        sqk_load(&cur, ahat_row + l * SQK_POLY_BYTES);
        if (!sqk_ahat_ok(&cur))
        {
          ret = SQK_RANGE;
          goto cleanup;
        }
        sq_poly_pointwise_montgomery(&cur, &z.vec[l]);
        sq_poly_add(&w1, &cur);
      }
      sq_poly_reduce(&w1);
    }
#endif

    /* tmp = c * t1_i * 2^d in NTT domain, with the precomputed NTT(t1_i * 2^d). */
    sqk_load(&tmp, region + SQK_REGION_T1HAT + i * SQK_POLY_BYTES);
    if (!sqk_t1hat_ok(&tmp))
    {
      ret = SQK_RANGE;
      goto cleanup;
    }
    sq_poly_pointwise_montgomery(&tmp, &cp);

    /* w1 = invNTT(w1 - c * t1_i * 2^d) */
    sq_poly_sub(&w1, &tmp);
    sq_poly_reduce(&w1);
    sq_poly_invntt_tomont(&w1);
    sq_poly_caddq(&w1);

    /* Hints decoded and validated from the signature (canonical encoding). */
    if (sq_sig_unpack_hints(&tmp, sig, i) != 0)
    {
      ret = SQK_INVALID_SIGNATURE;
      goto cleanup;
    }
    sq_poly_use_hint(&w1, &tmp);
    sq_polyw1_pack(buf + i * SQK_W1_PACKED_BYTES, &w1);
  }

  /* Call random oracle and verify challenge. */
  mld_H(c2, SQK_CTILDE_BYTES, mu, SQK_CRH_BYTES, buf, SQK_K * SQK_W1_PACKED_BYTES, NULL, 0);
  cmp = mld_ct_memcmp(c, c2, SQK_CTILDE_BYTES);
  ret = cmp == 0 ? SQK_OK : SQK_INVALID_SIGNATURE;

cleanup:
  /* Same buffers as the library's MLD_FREE sequence, then mld_sign_verify's prefix. */
#ifdef SQ_SERIAL
  mld_zeroize(&row, sizeof(row));
#else
  mld_zeroize(&cur, sizeof(cur));
#endif
  mld_zeroize(&tmp, sizeof(tmp));
  mld_zeroize(&w1, sizeof(w1));
  mld_zeroize(&cp, sizeof(cp));
  mld_zeroize(&z, sizeof(z));
  mld_zeroize(c2, sizeof(c2));
  mld_zeroize(c, sizeof(c));
  mld_zeroize(mu, sizeof(mu));
  mld_zeroize(buf, sizeof(buf));
  mld_zeroize(pre, sizeof(pre));
  return ret;
}
/* BEGIN M5.6 SCRATCH */
#undef z
#undef cp
#undef w1
#undef tmp
#ifdef SQ_SERIAL
#undef row
#else
#undef cur
#endif

/*
 * Verification with precomputed values (M5.6 entry point). region: the 36,928-byte derived
 * region of a FINALIZED account. m: the 162-byte message. sig: 3309 bytes. scratch:
 * scratch_len bytes reserved for this call (see the contract at the top of the file).
 */
int32_t sqk_verify(const uint8_t *region, const uint8_t *m, const uint8_t *sig, uint8_t *scratch,
                   uint32_t scratch_len)
{
  int32_t ret;
  if (scratch == NULL || scratch_len < sizeof(struct sqk_verify_scratch) ||
      ((uintptr_t)scratch % SQK_VERIFY_SCRATCH_ALIGN) != 0)
  {
    return SQK_BAD_ARGUMENT;
  }
#ifdef SQK_HEAP_BOUND_PROBE
  /* Diagnostic: read the first byte after scratch_len; the runtime must fault. */
  {
    volatile uint8_t probe = scratch[scratch_len];
    (void)probe;
  }
#endif
#ifdef SQK_SCRATCH_GUARD
  /* Diagnostic: non-zero content inside the scratch, a pattern after it. */
  memset(scratch, 0x5a, sizeof(struct sqk_verify_scratch));
  memset(scratch + sizeof(struct sqk_verify_scratch), 0xa5, scratch_len - sizeof(struct sqk_verify_scratch));
#endif
  ret = sqk_verify_body((struct sqk_verify_scratch *)(void *)scratch, region, m, sig);
#ifdef SQK_SCRATCH_GUARD
  {
    uint32_t k;
    for (k = 0; k < sizeof(struct sqk_verify_scratch); k++)
    {
      if (scratch[k] != 0)
      {
        return SQK_SCRATCH_NOT_ZEROIZED;
      }
    }
    for (k = sizeof(struct sqk_verify_scratch); k < scratch_len; k++)
    {
      if (scratch[k] != 0xa5)
      {
        return SQK_GUARD_VIOLATION;
      }
    }
  }
#endif
  return ret;
}
/* END M5.6 SCRATCH */

/*
 * M5.4.0 compute-unit profiling of ML-DSA-65 verification on Solana SBF.
 *
 * Experimental and isolated: this file is linked only into the profiling program
 * (profile.rs) built by profile/build.sh. It is never part of stage.so, verify.so,
 * candidate.so, the SDK or any distribution artifact, and it must never be deployed.
 *
 * It includes the pinned mldsa-native v2.1.0 single-file build with exactly the
 * configuration of experiments/sbf/low.c, so that the library code under test is the
 * same. It provides three things:
 *
 *   1. sqp_library_verify: the unmodified library entry point (sq_verify), as in low.c.
 *   2. sqp_segmented_verify: a copy of sq_verify / sq_verify_internal (mldsa-native
 *      v2.1.0, mldsa/src/sign.c) that calls the same library functions in the same
 *      order, with compute-unit marks between them. The copy must return the same
 *      result as sqp_library_verify on every input; the harness checks this.
 *   3. sqp_kernel: isolated microbenchmarks that call one library function n times.
 *
 * Marks read the remaining compute units with the sol_remaining_compute_units syscall.
 * The elapsed units between two consecutive marks are added to the category of the code
 * between them. The syscall is feature-gated (remaining_compute_units_syscall_enabled);
 * the harness activates that one feature in its profiling VM (see run_profile.py).
 * Every recorded delta includes the cost of one mark; the harness measures that cost
 * (calibration) and reports raw and corrected values separately.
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

/* ML-DSA-65 sizes (FIPS 204, Table 2), restated because the library undefines its macros. */
#define SQP_PK_BYTES 1952
#define SQP_SIG_BYTES 3309
#define SQP_MSG_BYTES 162
#define SQP_K 6
#define SQP_L 5
#define SQP_CTILDE_BYTES 48
#define SQP_CRH_BYTES 64
#define SQP_TR_BYTES 64
#define SQP_W1_PACKED_BYTES 128
#define SQP_Z_OFFSET 48
#define SQP_Z_BOUND (((int32_t)1 << 19) - 196) /* gamma1 - beta */
#define SQP_PRE_BYTES (2 + 255 + 11 + 64)      /* MLD_DOMAIN_SEPARATION_MAX_BYTES */
#define SQP_SEED_EXT_BYTES 64                  /* MLD_ALIGN_UP(MLDSA_SEEDBYTES + 2) */
/* The library's MLD_ALIGN expands to this attribute in this configuration (checked with clang -E). */
#define SQP_ALIGN __attribute__((aligned(32)))

_Static_assert(sizeof(mld_poly) == 256 * sizeof(int32_t), "unexpected mld_poly layout");
_Static_assert(sizeof(mld_polyvecl) == SQP_L * sizeof(mld_poly), "unexpected mld_polyvecl layout");

/*
 * Solana syscall: remaining compute units of the current instruction. Declared here like
 * the sol_memcpy_ and sol_memset_ syscalls that the library already uses; the program
 * loader resolves it by name. It takes no arguments and reads no program memory.
 */
extern uint64_t sol_remaining_compute_units(void);
static inline uint64_t sq_remaining(void) { return sol_remaining_compute_units(); }

/* Categories of the segmented verification. The order is the report order. */
enum
{
  C_PREFIX = 0,     /* domain separation prefix (empty context) */
  C_SIG_DECODE,     /* copy c~, unpack z */
  C_Z_NORM,         /* infinity-norm check of z */
  C_TR,             /* tr = H(pk): SHAKE256 over the 1952-byte public key */
  C_MU,             /* mu = H(tr || prefix || M) */
  C_NTT_Z,          /* NTT of the 5 polynomials of z */
  C_EXPAND_SETUP,   /* matrix_expand call: copies rho (lazy) or expands all of A (eager) */
  C_CHALLENGE,      /* SampleInBall (SHAKE256) */
  C_NTT_C,          /* NTT of c */
  C_EXPAND_A,       /* poly_uniform of A entries (lazy: inside each row; SHAKE128 + rejection) */
  C_ROW_AZ,         /* pointwise products, accumulation and reduction of row i of A*z */
  C_T1_UNPACK,      /* unpack t1_i and multiply by 2^d */
  C_NTT_T1,         /* NTT of t1_i * 2^d */
  C_MUL_CT1,        /* pointwise c * t1_i */
  C_SUB_REDUCE,     /* w = Az_i - c t1_i, reduce */
  C_INVNTT,         /* inverse NTT of w_i */
  C_CADDQ,          /* conditional add q */
  C_HINT_DECODE,    /* unpack and validate hints of row i (canonical encoding) */
  C_USE_HINT,       /* UseHint */
  C_W1_PACK,        /* pack w1_i */
  C_FINAL_HASH,     /* c~' = H(mu || w1) */
  C_COMPARE,        /* constant-time comparison of c~ and c~' */
  C_CLEANUP,        /* zeroization of intermediate buffers */
  C_ROW_SEED,       /* lazy row helper: seed copy and seed zeroization */
  SQP_CATEGORIES
};

typedef struct
{
  uint64_t units[SQP_CATEGORIES]; /* sum of raw deltas (each includes one mark) */
  uint32_t count[SQP_CATEGORIES]; /* number of deltas, i.e. marks charged */
  uint64_t first;                 /* remaining units at the first mark */
  uint64_t last;                  /* remaining units at the last mark */
  uint32_t marks;                 /* total number of marks */
} sqp_profile;

static void sqp_charge(sqp_profile *p, unsigned int category)
{
  uint64_t now = sq_remaining();
  p->units[category] += p->last - now;
  p->count[category] += 1;
  p->marks += 1;
  p->last = now;
}

/* 1. The library entry point, called exactly as experiments/sbf/low.c calls it. */
int sqp_library_verify(const uint8_t *pk, const uint8_t *m, const uint8_t *sig)
{
  return sq_verify(sig, m, SQP_MSG_BYTES, 0, 0, pk);
}

/* 2. Segmented copy of sq_verify and sq_verify_internal (pure ML-DSA, empty context). */
int sqp_segmented_verify(const uint8_t *pk, const uint8_t *m, const uint8_t *sig,
                         sqp_profile *p)
{
  int ret, cmp;
  unsigned int i;
  size_t pre_len;
  SQP_ALIGN uint8_t pre[SQP_PRE_BYTES];
  SQP_ALIGN uint8_t buf[SQP_K * SQP_W1_PACKED_BYTES];
  SQP_ALIGN uint8_t mu[SQP_CRH_BYTES];
  SQP_ALIGN uint8_t c[SQP_CTILDE_BYTES];
  SQP_ALIGN uint8_t c2[SQP_CTILDE_BYTES];
  SQP_ALIGN mld_polyvecl z;
  SQP_ALIGN mld_poly cp;
  SQP_ALIGN mld_polymat mat;
  SQP_ALIGN mld_poly w1;
  SQP_ALIGN mld_poly tmp;

  p->first = sq_remaining();
  p->last = p->first;
  p->marks = 1;

  /* sq_verify */
  pre_len = sq_prepare_domain_separation_prefix(pre, NULL, 0, NULL, 0, 0);
  sqp_charge(p, C_PREFIX);
  if (pre_len == 0)
  {
    ret = -9;
    goto cleanup;
  }

  /* sq_verify_internal, externalmu = 0 */
  memcpy(c, sig, SQP_CTILDE_BYTES);
  sq_polyvecl_unpack_z(&z, sig + SQP_Z_OFFSET);
  sqp_charge(p, C_SIG_DECODE);

  if (sq_polyvecl_chknorm(&z, SQP_Z_BOUND))
  {
    sqp_charge(p, C_Z_NORM);
    ret = -6;
    goto cleanup;
  }
  sqp_charge(p, C_Z_NORM);

  {
    SQP_ALIGN uint8_t hpk[SQP_TR_BYTES];
    mld_H(hpk, SQP_TR_BYTES, pk, SQP_PK_BYTES, NULL, 0, NULL, 0);
    sqp_charge(p, C_TR);
    mld_H(mu, SQP_CRH_BYTES, hpk, SQP_TR_BYTES, pre, pre_len, m, SQP_MSG_BYTES);
    mld_zeroize(hpk, sizeof(hpk));
    sqp_charge(p, C_MU);
  }

  sq_polyvecl_ntt(&z);
  sqp_charge(p, C_NTT_Z);
#ifdef SQ_SERIAL
  sq_polyvec_matrix_expand_eager(&mat, pk);
#else
  sq_polyvec_matrix_expand_lazy(&mat, pk);
#endif
  sqp_charge(p, C_EXPAND_SETUP);
  sq_poly_challenge(&cp, c);
  sqp_charge(p, C_CHALLENGE);
  sq_poly_ntt(&cp);
  sqp_charge(p, C_NTT_C);

  for (i = 0; i < SQP_K; i++)
  {
#ifdef SQ_SERIAL
    sq_polyvec_matrix_pointwise_montgomery_row_eager(&w1, &mat, &z, i);
    sqp_charge(p, C_ROW_AZ);
#else
    /* Body of sq_polyvec_matrix_pointwise_montgomery_row_lazy, same calls and order. */
    {
      unsigned int l;
      SQP_ALIGN uint8_t seed_ext[SQP_SEED_EXT_BYTES];
      memcpy(seed_ext, mat.rho, 32);
      sqp_charge(p, C_ROW_SEED);
      mld_polymat_expand_entry(&w1, seed_ext, 0, (uint8_t)i);
      sqp_charge(p, C_EXPAND_A);
      sq_poly_pointwise_montgomery(&w1, &z.vec[0]);
      sqp_charge(p, C_ROW_AZ);
      for (l = 1; l < SQP_L; l++)
      {
        mld_polymat_expand_entry(&mat.cur, seed_ext, (uint8_t)l, (uint8_t)i);
        sqp_charge(p, C_EXPAND_A);
        sq_poly_pointwise_montgomery(&mat.cur, &z.vec[l]);
        sq_poly_add(&w1, &mat.cur);
        sqp_charge(p, C_ROW_AZ);
      }
      sq_poly_reduce(&w1);
      sqp_charge(p, C_ROW_AZ);
      mld_zeroize(seed_ext, sizeof(seed_ext));
      sqp_charge(p, C_ROW_SEED);
    }
#endif

    sq_unpack_pk_t1(&tmp, pk, i);
    sq_poly_shiftl(&tmp);
    sqp_charge(p, C_T1_UNPACK);
    sq_poly_ntt(&tmp);
    sqp_charge(p, C_NTT_T1);
    sq_poly_pointwise_montgomery(&tmp, &cp);
    sqp_charge(p, C_MUL_CT1);

    sq_poly_sub(&w1, &tmp);
    sq_poly_reduce(&w1);
    sqp_charge(p, C_SUB_REDUCE);
    sq_poly_invntt_tomont(&w1);
    sqp_charge(p, C_INVNTT);
    sq_poly_caddq(&w1);
    sqp_charge(p, C_CADDQ);

    if (sq_sig_unpack_hints(&tmp, sig, i) != 0)
    {
      sqp_charge(p, C_HINT_DECODE);
      ret = -6;
      goto cleanup;
    }
    sqp_charge(p, C_HINT_DECODE);

    sq_poly_use_hint(&w1, &tmp);
    sqp_charge(p, C_USE_HINT);
    sq_polyw1_pack(buf + i * SQP_W1_PACKED_BYTES, &w1);
    sqp_charge(p, C_W1_PACK);
  }

  mld_H(c2, SQP_CTILDE_BYTES, mu, SQP_CRH_BYTES, buf, SQP_K * SQP_W1_PACKED_BYTES, NULL, 0);
  sqp_charge(p, C_FINAL_HASH);
  cmp = mld_ct_memcmp(c, c2, SQP_CTILDE_BYTES);
  ret = cmp == 0 ? 0 : -6;
  sqp_charge(p, C_COMPARE);

cleanup:
  /* Same buffers and order as the library's MLD_FREE sequence, then sq_verify's prefix. */
  mld_zeroize(&tmp, sizeof(tmp));
  mld_zeroize(&w1, sizeof(w1));
  mld_zeroize(&mat, sizeof(mat));
  mld_zeroize(&cp, sizeof(cp));
  mld_zeroize(&z, sizeof(z));
  mld_zeroize(c2, sizeof(c2));
  mld_zeroize(c, sizeof(c));
  mld_zeroize(mu, sizeof(mu));
  mld_zeroize(buf, sizeof(buf));
  mld_zeroize(pre, sizeof(pre));
  sqp_charge(p, C_CLEANUP);
  return ret;
}

/* Calibration: n consecutive marks with nothing between them. */
void sqp_calibrate(sqp_profile *p, uint32_t n)
{
  uint32_t i;
  p->first = sq_remaining();
  p->last = p->first;
  p->marks = 1;
  for (i = 0; i < n; i++)
  {
    sqp_charge(p, 0);
  }
}

/*
 * 3. Kernels. Each iteration restores a fresh input (so every call sees the same
 * well-formed operand and no signed overflow can accumulate), calls one library
 * function, and folds part of the output into a checksum that the program returns,
 * so the compiler cannot remove the call. Kernel 0 performs only the restore and the
 * fold; its cost is subtracted from the others by the harness.
 */
enum
{
  K_BASELINE = 0,   /* restore + fold only */
  K_KECCAK_F1600,   /* one Keccak-f[1600] permutation */
  K_POLY_UNIFORM,   /* one ExpandA entry (SHAKE128 + rejection sampling), entry (0,0) */
  K_SHAKE256_PK,    /* SHAKE256 of 1952 bytes to 64 bytes (the tr computation) */
  K_CHALLENGE,      /* SampleInBall */
  K_NTT,            /* forward NTT */
  K_INVNTT,         /* inverse NTT */
  K_POINTWISE,      /* pointwise Montgomery multiplication */
  K_POLYZ_UNPACK,   /* unpack one polynomial of z */
  K_POLY_CHKNORM,   /* norm check of one polynomial */
  K_T1_UNPACK,      /* unpack one t1 polynomial */
  K_HINT_UNPACK,    /* unpack and validate the hints of row 0 */
  K_USE_HINT,       /* UseHint on one polynomial */
  K_W1_PACK,        /* pack one w1 polynomial */
  K_REDUCE,         /* poly_reduce */
  K_ZEROIZE_A,      /* zeroize a buffer the size of mld_polymat */
  K_FINAL_HASH,     /* SHAKE256 of 64 + 768 bytes to 48 bytes */
  SQP_KERNELS
};

/*
 * Five parameters at most: SBF passes arguments in r1..r5, and a sixth argument goes through
 * the caller's stack, which the sBPF v2 build read back as a null pointer when this frame
 * was large. The kernels do not need the message.
 */
uint64_t sqp_kernel(uint32_t kernel, uint32_t n, const uint8_t *pk, const uint8_t *sig,
                    int32_t *status)
{
  uint32_t i;
  uint64_t fold = 0;
  SQP_ALIGN mld_poly source;
  SQP_ALIGN mld_poly work;
  SQP_ALIGN mld_poly other;
  SQP_ALIGN uint8_t seed[SQP_SEED_EXT_BYTES];
  SQP_ALIGN uint8_t out[SQP_CRH_BYTES];
  SQP_ALIGN uint8_t buf[SQP_W1_PACKED_BYTES];
  SQP_ALIGN uint64_t state[25];
  SQP_ALIGN mld_polymat scratch;

  *status = 0;
  if (kernel >= SQP_KERNELS)
  {
    *status = -1;
    return 0;
  }
  /* A well-formed operand: the first polynomial of z from the signature, in NTT form. */
  sq_polyz_unpack(&source, sig + SQP_Z_OFFSET);
  sq_poly_ntt(&source);
  sq_poly_reduce(&source);
  sq_polyz_unpack(&other, sig + SQP_Z_OFFSET + 640);
  sq_poly_ntt(&other);
  sq_poly_reduce(&other);
  memcpy(seed, pk, 32);
  seed[32] = 0;
  seed[33] = 0;
  memset(state, 0, sizeof(state));
  memset(&scratch, 0, sizeof(scratch));

  for (i = 0; i < n; i++)
  {
    memcpy(&work, &source, sizeof(work));
    switch (kernel)
    {
      case K_BASELINE:
        break;
      case K_KECCAK_F1600:
        state[0] ^= (uint64_t)i;
        sq_keccakf1600_permute(state);
        work.coeffs[0] ^= (int32_t)(state[1] & 0x7fff);
        break;
      case K_POLY_UNIFORM:
        sq_poly_uniform(&work, seed);
        break;
      case K_SHAKE256_PK:
        sq_shake256(out, SQP_TR_BYTES, pk, SQP_PK_BYTES);
        work.coeffs[0] ^= out[i % SQP_TR_BYTES];
        break;
      case K_CHALLENGE:
        sq_poly_challenge(&work, sig);
        break;
      case K_NTT:
        sq_poly_ntt(&work);
        break;
      case K_INVNTT:
        sq_poly_invntt_tomont(&work);
        break;
      case K_POINTWISE:
        sq_poly_pointwise_montgomery(&work, &other);
        break;
      case K_POLYZ_UNPACK:
        sq_polyz_unpack(&work, sig + SQP_Z_OFFSET + 640 * (i % SQP_L));
        break;
      case K_POLY_CHKNORM:
        sq_polyz_unpack(&work, sig + SQP_Z_OFFSET);
        work.coeffs[1] ^= (int32_t)sq_poly_chknorm(&work, SQP_Z_BOUND);
        break;
      case K_T1_UNPACK:
        sq_unpack_pk_t1(&work, pk, i % SQP_K);
        break;
      case K_HINT_UNPACK:
        work.coeffs[0] ^= sq_sig_unpack_hints(&work, sig, 0);
        break;
      case K_USE_HINT:
        sq_poly_use_hint(&work, &other);
        break;
      case K_W1_PACK:
        sq_polyw1_pack(buf, &work);
        work.coeffs[0] ^= buf[i % SQP_W1_PACKED_BYTES];
        break;
      case K_REDUCE:
        sq_poly_reduce(&work);
        break;
      case K_ZEROIZE_A:
        mld_zeroize(&scratch, sizeof(scratch));
        break;
      case K_FINAL_HASH:
      {
        SQP_ALIGN uint8_t w1buf[SQP_K * SQP_W1_PACKED_BYTES];
        memset(w1buf, (int)i, sizeof(w1buf));
        mld_H(out, SQP_CTILDE_BYTES, out, SQP_CRH_BYTES, w1buf, sizeof(w1buf), NULL, 0);
        work.coeffs[0] ^= out[0];
        break;
      }
      default:
        *status = -1;
        return 0;
    }
    fold = (fold * 31u) ^ (uint64_t)(uint32_t)work.coeffs[i % 256] ^ (uint64_t)(uint32_t)work.coeffs[0];
  }
  return fold;
}

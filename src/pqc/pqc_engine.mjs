// Unified Post-Quantum Cryptography (PQC) & Lattice Parameter Coordinator
// ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA (SPHINCS+) and Hybrid Migration Engine
// Pure Node.js ESM - Zero third-party runtime dependencies

import { PqcMigrationAuditor, PqcMigrationFindingType, PqcSchemeType } from './pqc_migration_auditor.mjs';
import { LatticeNttAuditor, LatticeNttFindingType } from './lattice_ntt_auditor.mjs';

export class PqcSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.migrationAuditor = new PqcMigrationAuditor(options);
    this.latticeAuditor = new LatticeNttAuditor(options);
  }

  /**
   * Run comprehensive Post-Quantum Cryptography safety audit.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object, pqcScheme: string }}
   */
  runPqcAudit(ast, filePath = 'anonymous.c', context = {}) {
    const migRes = this.migrationAuditor.auditPqcMigrationAst(ast, filePath, context);
    const latRes = this.latticeAuditor.auditLatticeNttAst(ast, filePath, context);

    const findings = [...migRes.findings, ...latRes.findings];
    const pqcScheme = this.detectPqcScheme(context.source || '', ast, filePath);

    return {
      findings,
      summary: {
        totalPqcViolations: findings.length,
        migrationViolations: migRes.summary.totalMigrationViolations,
        latticeNttViolations: latRes.summary.totalLatticeNttViolations,
        classicalDeprecations: migRes.summary.classicalDeprecations,
        mlkemViolations: migRes.summary.mlkemViolations,
        mldsaViolations: migRes.summary.mldsaViolations,
        slhdsaViolations: migRes.summary.slhdsaViolations,
        modularReductionViolations: latRes.summary.modularReductionViolations,
        centeredReductionViolations: latRes.summary.centeredReductionViolations,
        barrettViolations: latRes.summary.barrettViolations,
        unblindedPolyViolations: latRes.summary.unblindedPolyViolations,
        pqcScheme,
      },
      pqcScheme,
    };
  }

  /**
   * Classify target cryptographic scheme from source tokens and identifiers.
   * @param {string} source
   * @param {object} ast
   * @param {string} filePath
   * @returns {string}
   */
  detectPqcScheme(source = '', ast = null, filePath = '') {
    const text = (source + ' ' + filePath).toLowerCase();
    const hasHybrid = /hybrid|x25519_mlkem|x25519_kyber|composite/i.test(text);
    const hasMlkem = /mlkem|ml_kem|kyber|fips203/i.test(text);
    const hasMldsa = /mldsa|ml_dsa|dilithium|fips204/i.test(text);
    const hasSlhdsa = /slhdsa|slh_dsa|sphincs|fips205/i.test(text);
    const hasClassical = /rsa_|ecdsa|ecdh|secp256r1|prime256v1|dh_/i.test(text);

    if (hasHybrid) return PqcSchemeType.HYBRID_PQC;
    if (hasMlkem) return PqcSchemeType.ML_KEM;
    if (hasMldsa) return PqcSchemeType.ML_DSA;
    if (hasSlhdsa) return PqcSchemeType.SLH_DSA;
    if (hasClassical) return PqcSchemeType.CLASSICAL_LEGACY;
    return PqcSchemeType.GENERIC_PQC;
  }

  /**
   * Synthesize Post-Quantum Hybrid Key Encapsulation (X25519 + ML-KEM-768) wrapper.
   */
  synthesizeHybridKemWrapper(classical = 'X25519', pqc = 'ML-KEM-768') {
    return [
      `/* Post-Quantum Hybrid Key Encapsulation Wrapper (${classical} + ${pqc}) */`,
      `/* FIPS 203 Compliant Hybrid Key Derivation Function (HKDF-SHA256) */`,
      `#include <openssl/evp.h>`,
      `#include <openssl/kdf.h>`,
      ``,
      `typedef struct {`,
      `    uint8_t classical_shared_secret[32];`,
      `    uint8_t pqc_shared_secret[32];`,
      `} hybrid_secrets_t;`,
      ``,
      `int derive_hybrid_session_key(const hybrid_secrets_t *secrets, uint8_t *out_key, size_t key_len) {`,
      `    uint8_t combined_ikm[64];`,
      `    memcpy(combined_ikm, secrets->classical_shared_secret, 32);`,
      `    memcpy(combined_ikm + 32, secrets->pqc_shared_secret, 32);`,
      ``,
      `    /* Derive combined hybrid symmetric session key via HKDF-Extract and Expand */`,
      `    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);`,
      `    if (!pctx) return -1;`,
      `    if (EVP_PKEY_derive_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }`,
      `    if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }`,
      `    if (EVP_PKEY_CTX_set1_hkdf_key(pctx, combined_ikm, sizeof(combined_ikm)) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }`,
      `    int ret = EVP_PKEY_derive(pctx, out_key, &key_len);`,
      `    EVP_PKEY_CTX_free(pctx);`,
      `    OPENSSL_cleanse(combined_ikm, sizeof(combined_ikm));`,
      `    return (ret > 0) ? 0 : -1;`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize Constant-Time Barrett Modular Reduction (q = 3329 for ML-KEM).
   */
  synthesizeConstantTimeBarrettReduction(modulus = 3329) {
    if (modulus === 3329) {
      return [
        `/* Constant-Time Branchless Barrett Reduction for ML-KEM Modulus q = 3329 */`,
        `#include <stdint.h>`,
        ``,
        `static inline int16_t ct_barrett_reduce_q3329(int32_t a) {`,
        `    const int32_t v = ((1U << 26) + 3329 / 2) / 3329; /* 20159 */`,
        `    int32_t t = (int32_t)(((int64_t)v * a + (1 << 25)) >> 26);`,
        `    t *= 3329;`,
        `    return (int16_t)(a - t);`,
        `}`,
      ].join('\n');
    }

    return [
      `/* Constant-Time Branchless Barrett Reduction for Modulus q = ${modulus} */`,
      `#include <stdint.h>`,
      ``,
      `static inline int32_t ct_barrett_reduce(int64_t a, int32_t q, int32_t v, int shift) {`,
      `    int64_t t = ((int64_t)v * a + (1LL << (shift - 1))) >> shift;`,
      `    return (int32_t)(a - t * q);`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize Constant-Time Centered Modular Reduction ([-q/2, q/2]).
   */
  synthesizeConstantTimeCenteredReduction(modulus = 3329) {
    const halfQ = Math.floor((modulus - 1) / 2);
    return [
      `/* Constant-Time Branchless Centered Reduction (q = ${modulus}, range [ -${halfQ}, ${halfQ} ]) */`,
      `#include <stdint.h>`,
      ``,
      `static inline int16_t ct_centered_reduce_q${modulus}(int16_t r) {`,
      `    /* Compute sign-extended mask: 0xFFFF if r > ${halfQ}, else 0x0000 */`,
      `    int16_t diff = ${halfQ} - r;`,
      `    int16_t mask = diff >> 15;`,
      `    return r - (mask & ${modulus});`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize FIPS 203 Compliant Constant-Time Implicit Rejection Decapsulation Logic.
   */
  synthesizeImplicitRejectionDecapsulation(variant = 'ML-KEM-768') {
    return [
      `/* FIPS 203 Section 7.3: Constant-Time Implicit Rejection Decapsulation */`,
      `/* On re-encryption divergence, derive pseudo-random shared secret from seed z */`,
      `#include <stdint.h>`,
      `#include <string.h>`,
      ``,
      `void mlkem_implicit_reject_select(`,
      `    uint8_t *shared_secret,`,
      `    const uint8_t *computed_secret,`,
      `    const uint8_t *sk_implicit_seed_z,`,
      `    const uint8_t *received_ciphertext,`,
      `    size_t ct_len,`,
      `    uint8_t cmp_fail_flag /* 0 = match, 1 = mismatch */`,
      `) {`,
      `    uint8_t reject_key[32];`,
      `    /* Derive pseudo-random key K_reject = SHAKE256(z || c) in constant time */`,
      `    shake256_kdf(reject_key, 32, sk_implicit_seed_z, 32, received_ciphertext, ct_len);`,
      ``,
      `    /* Constant-time conditional move: if cmp_fail_flag != 0 select reject_key */`,
      `    const uint8_t mask = -cmp_fail_flag;`,
      `    for (size_t i = 0; i < 32; i++) {`,
      `        shared_secret[i] = computed_secret[i] ^ (mask & (computed_secret[i] ^ reject_key[i]));`,
      `    }`,
      `}`,
    ].join('\n');
  }

  /**
   * Synthesize FIPS 204 Compliant Signature Infinity Norm Bound Verification.
   */
  synthesizeNormBoundVerification(variant = 'ML-DSA-65') {
    return [
      `/* FIPS 204 Section 6.2: Constant-Time Infinity Norm Verification */`,
      `#include <stdint.h>`,
      ``,
      `int mldsa_verify_norm_bound(const int32_t *z, size_t len, int32_t gamma1, int32_t beta) {`,
      `    const int32_t bound = gamma1 - beta;`,
      `    int32_t violation = 0;`,
      `    for (size_t i = 0; i < len; i++) {`,
      `        /* Constant-time absolute value */`,
      `        int32_t val = z[i];`,
      `        int32_t mask = val >> 31;`,
      `        int32_t abs_val = (val ^ mask) - mask;`,
      `        violation |= (bound - 1 - abs_val) >> 31;`,
      `    }`,
      `    return (violation == 0) ? 0 : -1; /* 0 = valid bound, -1 = out of bounds */`,
      `}`,
    ].join('\n');
  }
}

/**
 * Convenience helper to run PQC safety audit.
 */
export function runPqcSafetyAudit(ast, filePath = 'anonymous.c', context = {}, options = {}) {
  const engine = new PqcSafetyEngine(options);
  return engine.runPqcAudit(ast, filePath, context);
}

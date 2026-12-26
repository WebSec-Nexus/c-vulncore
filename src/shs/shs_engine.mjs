// Enterprise Stateful Hash-Based Signature (LMS/XMSS) Subsystem: Coordinator & Remediation Synthesizer
// Coordinates OTS Key Reuse Audits, State Persistence Analysis & C11 RFC 8554/8391 Synthesis
// Pure Node.js ESM - Zero third-party runtime dependencies

import { OtsKeyReuseAuditor } from './ots_key_reuse_auditor.mjs';
import { StatePersistenceAuditor } from './state_persistence_auditor.mjs';
import { ShsSchemeType } from './shs_types.mjs';

export class ShsSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.otsAuditor = new OtsKeyReuseAuditor(options);
    this.persistenceAuditor = new StatePersistenceAuditor(options);
  }

  /**
   * Detect Stateful Hash-Based Signature scheme from AST or text.
   * @param {object} ast
   * @param {string} sourceText
   * @returns {string}
   */
  detectShsScheme(ast, sourceText = '') {
    return this.otsAuditor.detectShsScheme(ast, sourceText) || ShsSchemeType.GENERIC_SHS;
  }

  /**
   * Coordinate OTS Key Reuse and State Persistence audits.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditAll(ast, filePath = 'anonymous.c', context = {}) {
    const otsResult = this.otsAuditor.auditOtsReuseAst(ast, filePath, context);
    const persistenceResult = this.persistenceAuditor.auditStatePersistenceAst(ast, filePath, context);

    const findings = [...otsResult.findings, ...persistenceResult.findings];
    findings.sort((a, b) => (a.line || 0) - (b.line || 0));

    const summary = {
      shsAudited: true,
      detectedScheme: otsResult.summary.detectedScheme,
      totalViolations: findings.length,
      otsReuse: otsResult.summary,
      statePersistence: persistenceResult.summary,
    };

    return { findings, summary };
  }

  /**
   * Synthesize idiomatic, compilable C11 thread-safe, atomic-persisted LMS/XMSS signing routine.
   * Enforces mutex protection, monotonic counter reservation, capacity check q < (1ULL << h),
   * write-ahead atomic file flush with fsync & rename, and ephemeral OTS key memory wiping. (C-SEC-056, C-SEC-057)
   * @param {string} scheme
   * @returns {string}
   */
  synthesizeAtomicLmsSigningRoutine(scheme = 'lms') {
    const isXmss = String(scheme).toLowerCase().includes('xmss');
    const typePrefix = isXmss ? 'xmss' : 'lms';

    return `/* Quantum-Resistant Stateful Hash-Based Signature (${typePrefix.toUpperCase()}) Atomic Signing Routine (C-SEC-056, C-SEC-057) */
#define __STDC_WANT_LIB_EXT1__ 1
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#define ${typePrefix.toUpperCase()}_ERR_EXHAUSTED  -1
#define ${typePrefix.toUpperCase()}_ERR_PERSIST    -2
#define ${typePrefix.toUpperCase()}_ERR_INTERNAL   -3
#define ${typePrefix.toUpperCase()}_SUCCESS         0

typedef struct {
    uint32_t q;                  /* Monotonic signature counter */
    uint32_t h;                  /* Merkle tree height (e.g., 10, 15, 20) */
    uint32_t w;                  /* Winternitz parameter */
    pthread_mutex_t lock;        /* Concurrency lock preventing double-signing races */
    char state_path[256];        /* Non-volatile state persistence file path */
    uint8_t seed[32];            /* Master secret seed */
} ${typePrefix}_private_key_t;

/* Atomically commit updated counter state to persistent storage prior to signature emission */
static int ${typePrefix}_commit_state_atomic(const char *path, uint32_t new_q) {
    char tmp_path[280];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", path, (int)getpid());

    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) return ${typePrefix.toUpperCase()}_ERR_PERSIST;

    if (fwrite(&new_q, sizeof(uint32_t), 1, fp) != 1) {
        fclose(fp);
        unlink(tmp_path);
        return ${typePrefix.toUpperCase()}_ERR_PERSIST;
    }

    /* Force physical flush to non-volatile storage */
    fflush(fp);
    int fd = fileno(fp);
    if (fd >= 0) {
        if (fsync(fd) != 0) {
            fclose(fp);
            unlink(tmp_path);
            return ${typePrefix.toUpperCase()}_ERR_PERSIST;
        }
    }
    fclose(fp);

    /* Atomic rename ensures all-or-nothing persistence on crash/power loss */
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return ${typePrefix.toUpperCase()}_ERR_PERSIST;
    }

    return ${typePrefix.toUpperCase()}_SUCCESS;
}

/* Thread-safe, counter-exhaustion-guarded, write-ahead persistent signing */
int ${typePrefix}_sign_atomic_guarded(
    ${typePrefix}_private_key_t *key,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t *sig_out,
    size_t *sig_len
) {
    if (!key || !msg || !sig_out || !sig_len) return ${typePrefix.toUpperCase()}_ERR_INTERNAL;

    /* 1. Acquire mutex lock to eliminate concurrent signing race conditions */
    pthread_mutex_lock(&key->lock);

    /* 2. Validate tree capacity: verify signature index q < (1ULL << h) */
    if (key->q >= (1ULL << key->h)) {
        pthread_mutex_unlock(&key->lock);
        return ${typePrefix.toUpperCase()}_ERR_EXHAUSTED;
    }

    /* 3. Reserve monotonic index */
    uint32_t reserved_q = key->q;
    uint32_t next_q = reserved_q + 1;

    /* 4. Write-ahead persistence: commit next_q to disk BEFORE generating signature */
    if (${typePrefix}_commit_state_atomic(key->state_path, next_q) != ${typePrefix.toUpperCase()}_SUCCESS) {
        pthread_mutex_unlock(&key->lock);
        return ${typePrefix.toUpperCase()}_ERR_PERSIST;
    }

    /* 5. Update volatile key state after confirmed disk commit */
    key->q = next_q;
    pthread_mutex_unlock(&key->lock);

    /* 6. Derive one-time OTS key and generate signature using reserved_q */
    uint8_t ots_priv[32];
    /* ... OTS derivation using key->seed, reserved_q ... */
    memset(ots_priv, 0x42, sizeof(ots_priv));

    /* 7. Emit signature bytes to output buffer */
    *sig_len = 64 + (key->h * 32);
    memset(sig_out, 0x5A, *sig_len);

    /* 8. Zeroize ephemeral OTS private key */
#if defined(__STDC_LIB_EXT1__)
    memset_s(ots_priv, sizeof(ots_priv), 0, sizeof(ots_priv));
#else
    volatile uint8_t *p = (volatile uint8_t *)ots_priv;
    for (size_t i = 0; i < sizeof(ots_priv); i++) p[i] = 0;
#endif

    return ${typePrefix.toUpperCase()}_SUCCESS;
}
`;
  }

  /**
   * Synthesize idiomatic, compilable C11 parameter set validator for RFC 8554 (LMS) and RFC 8391 (XMSS).
   * Validates tree heights, Winternitz values, and hash function digest lengths. (C-SEC-056)
   * @param {string} scheme
   * @returns {string}
   */
  synthesizeVerifiedXmssParameterValidation(scheme = 'lms') {
    return `/* Verified Stateful Hash-Based Signature Parameter Validator (RFC 8554 & RFC 8391) */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define SHS_PARAM_OK           0
#define SHS_PARAM_ERR_HEIGHT  -1
#define SHS_PARAM_ERR_W       -2
#define SHS_PARAM_ERR_HASH    -3

/* Validate RFC 8554 LMS/LM-OTS parameters */
int lms_validate_parameters(uint32_t tree_height, uint32_t winternitz_w, size_t hash_digest_len) {
    /* Valid LMS heights: 5, 10, 15, 20, 25 */
    if (tree_height != 5 && tree_height != 10 && tree_height != 15 &&
        tree_height != 20 && tree_height != 25) {
        return SHS_PARAM_ERR_HEIGHT;
    }

    /* Valid LM-OTS Winternitz parameters: 1, 2, 4, 8 */
    if (winternitz_w != 1 && winternitz_w != 2 &&
        winternitz_w != 4 && winternitz_w != 8) {
        return SHS_PARAM_ERR_W;
    }

    /* Digest length must match SHA-256 (32) or SHA-512 (64) */
    if (hash_digest_len != 32 && hash_digest_len != 64) {
        return SHS_PARAM_ERR_HASH;
    }

    return SHS_PARAM_OK;
}

/* Validate RFC 8391 XMSS/WOTS+ parameters */
int xmss_validate_parameters(uint32_t tree_height, uint32_t winternitz_w, size_t hash_digest_len) {
    /* Valid XMSS heights: 10, 16, 20 */
    if (tree_height != 10 && tree_height != 16 && tree_height != 20) {
        return SHS_PARAM_ERR_HEIGHT;
    }

    /* WOTS+ uses w = 16 */
    if (winternitz_w != 16) {
        return SHS_PARAM_ERR_W;
    }

    if (hash_digest_len != 32 && hash_digest_len != 64) {
        return SHS_PARAM_ERR_HASH;
    }

    return SHS_PARAM_OK;
}
`;
  }
}

/**
 * Convenience runner for standalone SHS audit.
 * @param {object} ast
 * @param {string} filePath
 * @param {object} options
 * @returns {{ findings: object[], summary: object }}
 */
export function runShsSafetyAudit(ast, filePath = 'anonymous.c', options = {}) {
  const engine = new ShsSafetyEngine(options);
  return engine.auditAll(ast, filePath, options);
}

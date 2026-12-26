// Enterprise Stateful Hash-Based Signature (LMS/XMSS) Subsystem Types & Invariant Constants
// RFC 8554 (LMS/HSS) & RFC 8391 (XMSS/XMSS-MT) Quantum-Resistant Parameters
// Pure Node.js ESM - Zero third-party runtime dependencies

/**
 * Supported Stateful Hash-Based Signature Schemes.
 */
export const ShsSchemeType = {
  LMS: 'LMS',
  HSS: 'HSS',
  XMSS: 'XMSS',
  XMSS_MT: 'XMSS_MT',
  GENERIC_SHS: 'GENERIC_SHS',
};

/**
 * One-Time Signature (OTS) Key Reuse & Parameter Finding Types (C-SEC-056).
 */
export const OtsReuseFindingType = {
  SHS_OTS_KEY_REUSE: 'SHS_OTS_KEY_REUSE',
  SHS_SIGNATURE_COUNTER_EXHAUSTION: 'SHS_SIGNATURE_COUNTER_EXHAUSTION',
  SHS_PARAMETER_MISMATCH: 'SHS_PARAMETER_MISMATCH',
  SHS_STATIC_SIGNING_INDEX: 'SHS_STATIC_SIGNING_INDEX',
};

/**
 * State Persistence & Concurrency Race Hazard Finding Types (C-SEC-057).
 */
export const StatePersistenceFindingType = {
  SHS_STATE_PERSISTENCE_OMISSION: 'SHS_STATE_PERSISTENCE_OMISSION',
  SHS_NON_ATOMIC_STATE_FLUSH: 'SHS_NON_ATOMIC_STATE_FLUSH',
  SHS_CONCURRENT_SIGNING_RACE: 'SHS_CONCURRENT_SIGNING_RACE',
  SHS_PRE_COMMIT_VIOLATION: 'SHS_PRE_COMMIT_VIOLATION',
};

/**
 * RFC 8554 Valid Parameter Sets for LMS and LM-OTS.
 */
export const RFC8554_LMS_PARAMETERS = {
  validHeights: [5, 10, 15, 20, 25],
  validWinternitz: [1, 2, 4, 8],
  validHashAlgs: ['SHA256', 'SHAKE256', 'SHA-256', 'SHAKE-256', 'SHA512', 'SHA-512'],
  algorithmTypes: {
    LMS_SHA256_M32_H5: { id: 0x00000005, h: 5, m: 32 },
    LMS_SHA256_M32_H10: { id: 0x00000006, h: 10, m: 32 },
    LMS_SHA256_M32_H15: { id: 0x00000007, h: 15, m: 32 },
    LMS_SHA256_M32_H20: { id: 0x00000008, h: 20, m: 32 },
    LMS_SHA256_M32_H25: { id: 0x00000009, h: 25, m: 32 },
  },
  lmOtsTypes: {
    LMOTS_SHA256_N32_W1: { id: 0x00000001, n: 32, w: 1, p: 265 },
    LMOTS_SHA256_N32_W2: { id: 0x00000002, n: 32, w: 2, p: 133 },
    LMOTS_SHA256_N32_W4: { id: 0x00000003, n: 32, w: 4, p: 67 },
    LMOTS_SHA256_N32_W8: { id: 0x00000004, n: 32, w: 8, p: 34 },
  },
};

/**
 * RFC 8391 Valid Parameter Sets for XMSS and XMSS-MT.
 */
export const RFC8391_XMSS_PARAMETERS = {
  validHeights: [10, 16, 20],
  validMtTotalHeights: [20, 40, 60],
  validMtLayers: [2, 3, 4, 6, 8, 10],
  validWinternitz: [16],
  validHashAlgs: ['SHA256', 'SHAKE128', 'SHAKE256', 'SHA512', 'SHA-256', 'SHAKE-256'],
};

// Enterprise Quantum Key Distribution (QKD) & Photonic Entropy Coordinator Engine
// Orchestrates BB84, Decoy-State QKD, Cascade/LDPC Reconciliation, Toeplitz Privacy Amplification,
// Continuous-Variable QKD (CV-QKD GMCS / LLO / TLO), and Optical Entropy Audits
// Pure Node.js ESM - Zero third-party runtime dependencies

import { QkdProtocolAuditor, QkdProtocolType } from './qkd_protocol_auditor.mjs';
import { PhotonicEntropyAuditor } from './photonic_entropy_auditor.mjs';
import { QkdReconciliationAuditor, QkdReconciliationFindingType } from './qkd_reconciliation_auditor.mjs';
import { PrivacyAmplificationAuditor, PrivacyAmplificationFindingType } from './privacy_amplification_auditor.mjs';
import { CvQkdAuditor, CvQkdFindingType, CV_QKD_CONSTANTS } from './cv_qkd_auditor.mjs';

export class QkdSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.qkdAuditor = new QkdProtocolAuditor(options);
    this.photonicAuditor = new PhotonicEntropyAuditor(options);
    this.reconciliationAuditor = new QkdReconciliationAuditor(options);
    this.privacyAuditor = new PrivacyAmplificationAuditor(options);
    this.cvQkdAuditor = new CvQkdAuditor(options);
  }

  detectScheme(ast, sourceText = '') {
    const cvScheme = this.cvQkdAuditor.detectCvQkd(ast, sourceText);
    if (cvScheme) return cvScheme;
    const qkdProto = this.qkdAuditor.detectQkdProtocol(ast, sourceText);
    if (qkdProto) return qkdProto;
    const reconScheme = this.reconciliationAuditor.detectReconciliationScheme(ast, sourceText);
    if (reconScheme) return `QKD_${reconScheme}`;
    if (this.privacyAuditor.detectPrivacyAmplification(ast, sourceText)) return 'QKD_TOEPLITZ_PA';
    if (/qrng|spad|photonic|laser_phase|vacuum_noise/i.test(sourceText)) {
      return 'QRNG_PHOTONIC';
    }
    return 'GENERIC_OPTICAL';
  }

  auditAll(ast, filePath = 'anonymous.c', context = {}) {
    const qkdResult = this.qkdAuditor.auditQkdProtocolAst(ast, filePath, context);
    const photonicResult = this.photonicAuditor.auditPhotonicEntropyAst(ast, filePath, context);
    const reconResult = this.reconciliationAuditor.auditReconciliationAst(ast, filePath, context);
    const privacyResult = this.privacyAuditor.auditPrivacyAmplificationAst(ast, filePath, context);
    const cvResult = this.cvQkdAuditor.auditCvQkdAst(ast, filePath, context);

    const findings = [
      ...qkdResult.findings,
      ...photonicResult.findings,
      ...reconResult.findings,
      ...privacyResult.findings,
      ...cvResult.findings,
    ];

    const summary = {
      detectedScheme: this.detectScheme(ast, context.source || ''),
      totalViolations: findings.length,
      qkd: qkdResult.summary,
      photonic: photonicResult.summary,
      reconciliation: reconResult.summary,
      privacyAmplification: privacyResult.summary,
      cvQkd: cvResult.summary,
    };

    return { findings, summary };
  }

  /**
   * Synthesize information-theoretic QBER abort guard in compilable C.
   */
  synthesizeQberGuard(maxQber = 0.11) {
    return `/* Information-Theoretic QBER Assertion & Secure Key Purge (NIST / ETSI QKD 004) */
#define QKD_MAX_QBER_THRESHOLD ${maxQber}f

static inline int qkd_assert_qber_and_sanitize(double computed_qber, uint8_t *sifted_key, size_t key_len) {
    if (computed_qber > QKD_MAX_QBER_THRESHOLD || computed_qber < 0.0) {
        /* Information-theoretic bound exceeded: Eve detected. Immediate memory sanitization. */
        volatile uint8_t *p = (volatile uint8_t *)sifted_key;
        for (size_t i = 0; i < key_len; i++) {
            p[i] = 0x00;
        }
#if defined(__GNUC__) || defined(__clang__)
        __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
        return -1; /* QKD_ABORT_EAVESDROPPER_DETECTED */
    }
    return 0; /* QBER within bounds, safe to proceed to error reconciliation */
}`;
  }

  /**
   * Synthesize NIST SP 800-90B Continuous Health Test (RCT and APT) in compilable C.
   */
  synthesizeSp80090bHealthGuard() {
    return `/* NIST SP 800-90B Section 4.4 Continuous Health Tests (RCT & APT) */
typedef struct {
    uint32_t last_sample;
    uint32_t repetition_count;
    uint32_t rct_cutoff;
    uint32_t window_samples[512];
    size_t window_idx;
    uint32_t apt_cutoff;
} sp80090b_health_ctx_t;

static inline int sp80090b_continuous_health_check(sp80090b_health_ctx_t *ctx, uint32_t sample) {
    /* 1. Repetition Count Test (RCT) */
    if (sample == ctx->last_sample) {
        ctx->repetition_count++;
        if (ctx->repetition_count >= ctx->rct_cutoff) {
            return -1; /* HEALTH_TEST_RCT_FAILED: Stuck bit / hardware lockup */
        }
    } else {
        ctx->last_sample = sample;
        ctx->repetition_count = 1;
    }

    /* 2. Adaptive Proportion Test (APT) */
    ctx->window_samples[ctx->window_idx] = sample;
    ctx->window_idx = (ctx->window_idx + 1) % 512;
    if (ctx->window_idx == 0) {
        uint32_t match_count = 0;
        uint32_t target = ctx->window_samples[0];
        for (size_t i = 0; i < 512; i++) {
            if (ctx->window_samples[i] == target) match_count++;
        }
        if (match_count >= ctx->apt_cutoff) {
            return -2; /* HEALTH_TEST_APT_FAILED: Statistical bias / optical blinding */
        }
    }
    return 0; /* Health check passed */
}`;
  }

  /**
   * Synthesize Cascade Reconciliation with Leakage Tracking and Constant-Time Syndrome Comparison.
   */
  synthesizeCascadeReconciliationGuard() {
    return `/* Cascade Reconciliation with Strict Leakage Accounting & Constant-Time Syndrome Check */
typedef struct {
    size_t leak_ir_bits;       /* Cumulative disclosed parity bits over classical channel */
    size_t max_passes;         /* Bounded iteration limit against infinite loops */
    size_t max_block_size;     /* Upper bound on dynamic block partitioning */
} qkd_reconciliation_ctx_t;

static inline int qkd_constant_time_syndrome_cmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0 ? 0 : -1;
}

static inline int qkd_cascade_exchange_block_parity(
    qkd_reconciliation_ctx_t *ctx,
    uint8_t local_parity,
    uint8_t remote_parity
) {
    /* Track 1 bit of public syndrome exposure */
    ctx->leak_ir_bits++;
    return (local_parity == remote_parity) ? 0 : 1;
}`;
  }

  /**
   * Synthesize Toeplitz Matrix Universal Hashing Extractor for Privacy Amplification.
   */
  synthesizeToeplitzExtractor() {
    return `/* Information-Theoretically Secure Toeplitz Universal Hashing Extractor */
static inline void qkd_toeplitz_extract(
    const uint8_t *sifted_key, size_t in_bits,
    const uint8_t *seed, size_t out_bits,
    uint8_t *extracted_key
) {
    size_t out_bytes = (out_bits + 7) / 8;
    for (size_t i = 0; i < out_bytes; i++) extracted_key[i] = 0;

    for (size_t i = 0; i < out_bits; i++) {
        uint8_t parity = 0;
        for (size_t j = 0; j < in_bits; j++) {
            size_t seed_idx = i + in_bits - 1 - j;
            uint8_t seed_bit = (seed[seed_idx / 8] >> (seed_idx % 8)) & 1;
            uint8_t key_bit = (sifted_key[j / 8] >> (j % 8)) & 1;
            parity ^= (seed_bit & key_bit);
        }
        extracted_key[i / 8] |= (parity << (i % 8));
    }
}`;
  }

  /**
   * Synthesize Toeplitz Matrix Universal Hashing Extractor with Leakage Deduction and Zeroization.
   */
  synthesizeToeplitzPrivacyAmplification() {
    return `/* Information-Theoretically Secure Toeplitz Universal Hashing with Leftover Hash Lemma & Zeroization */
static inline int qkd_privacy_amplification(
    uint8_t *sifted_key, size_t n_bits,
    size_t leak_ir_bits, double h_qber, size_t security_param,
    const uint8_t *qrng_seed,
    uint8_t *final_key, size_t *out_bits
) {
    /* Leftover Hash Lemma Bound: m <= n * (1 - h(QBER)) - leak_ir - 2*security_param */
    double theoretical_entropy = (double)n_bits * (1.0 - h_qber);
    if ((double)leak_ir_bits + 2.0 * (double)security_param >= theoretical_entropy) {
        return -1; /* Entropy insufficient to extract secure key */
    }
    size_t target_m = (size_t)(theoretical_entropy - (double)leak_ir_bits - 2.0 * (double)security_param);
    *out_bits = target_m;

    /* Perform Toeplitz extraction */
    size_t out_bytes = (target_m + 7) / 8;
    for (size_t i = 0; i < out_bytes; i++) final_key[i] = 0;

    for (size_t i = 0; i < target_m; i++) {
        uint8_t parity = 0;
        for (size_t j = 0; j < n_bits; j++) {
            size_t seed_idx = i + n_bits - 1 - j;
            uint8_t seed_bit = (qrng_seed[seed_idx / 8] >> (seed_idx % 8)) & 1;
            uint8_t key_bit = (sifted_key[j / 8] >> (j % 8)) & 1;
            parity ^= (seed_bit & key_bit);
        }
        final_key[i / 8] |= (parity << (i % 8));
    }

    /* Wipe raw sifted key memory */
    volatile uint8_t *p = (volatile uint8_t *)sifted_key;
    for (size_t i = 0; i < (n_bits + 7) / 8; i++) p[i] = 0x00;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
    return 0;
}`;
  }

  /**
   * Synthesize CV-QKD Local Oscillator Intensity Monitor, Saturation Guard & Pilot Phase Drift Compensator (C-SEC-060).
   */
  synthesizeLoIntensityAndPhaseCompensationGuard(expectedLoMw = 10.0, tolerance = 0.05, satVoltage = 2.0) {
    return `/* Enterprise CV-QKD Local Oscillator Intensity Monitor & Pilot Phase Drift Compensator (C-SEC-060) */
#include <math.h>
#include <stdint.h>
#include <stddef.h>

#define CV_QKD_EXPECTED_LO_POWER_MW ${expectedLoMw}f
#define CV_QKD_LO_POWER_TOLERANCE ${tolerance}f     /* ${(tolerance * 100).toFixed(0)}% allowable deviation */
#define CV_QKD_HOMODYNE_SAT_VOLTAGE ${satVoltage}f    /* ${satVoltage.toFixed(1)}V photodiode saturation ceiling */

typedef struct {
    double expected_lo_power;
    double lo_power_tolerance;
    double saturation_voltage;
    double current_phase_drift;
} cv_qkd_receiver_hw_ctx_t;

static inline int cv_qkd_verify_lo_and_compensate(
    const cv_qkd_receiver_hw_ctx_t *hw_ctx,
    double measured_lo_power,
    double raw_homodyne_voltage,
    double pilot_phase_est,
    double *quad_x,
    double *quad_p
) {
    /* 1. Continuous Local Oscillator (LO) Intensity & Blinding Guard */
    double diff = measured_lo_power - hw_ctx->expected_lo_power;
    if (diff < 0) diff = -diff;
    if (diff > hw_ctx->lo_power_tolerance * hw_ctx->expected_lo_power) {
        return -1; /* CV_QKD_ABORT_LO_INTENSITY_TAMPERING */
    }

    /* 2. Homodyne Photodiode Saturation & Clipping Guard */
    double abs_v = raw_homodyne_voltage < 0 ? -raw_homodyne_voltage : raw_homodyne_voltage;
    if (abs_v >= hw_ctx->saturation_voltage) {
        return -2; /* CV_QKD_ABORT_DETECTOR_SATURATED */
    }

    /* 3. Real-Time Pilot Phase Drift Compensation (Laser Phase Noise) */
    double cos_phi = cos(pilot_phase_est);
    double sin_phi = sin(pilot_phase_est);
    double orig_x = *quad_x;
    double orig_p = *quad_p;
    *quad_x = orig_x * cos_phi + orig_p * sin_phi;
    *quad_p = -orig_x * sin_phi + orig_p * cos_phi;

    return 0; /* Hardware verified and phase compensated */
}`;
  }

  synthesizeCvQkdLoMonitorGuard(expectedLoMw = 10.0, tolerance = 0.05, satVoltage = 2.0) {
    return this.synthesizeLoIntensityAndPhaseCompensationGuard(expectedLoMw, tolerance, satVoltage);
  }

  synthesizeExcessNoiseThresholdGuard(maxExcessNoise = 0.05, beta = 0.95) {
    return this.synthesizeExcessNoiseAndShotNoiseCalibrationGuard(maxExcessNoise, beta);
  }

  synthesizeSnuCalibrationRoutine() {
    return `/* Enterprise CV-QKD Shot-Noise Unit (SNU) Normalization Routine (C-SEC-061) */
static inline double cv_qkd_normalize_to_snu(double raw_variance, double vacuum_shot_noise_variance_n0) {
    if (vacuum_shot_noise_variance_n0 <= 0.0) return -1.0;
    return raw_variance / vacuum_shot_noise_variance_n0;
}`;
  }

  /**
   * Synthesize CV-QKD Channel Excess Noise & Dynamic Shot Noise Calibration Guard (C-SEC-061).
   */
  synthesizeExcessNoiseAndShotNoiseCalibrationGuard(maxExcessNoise = 0.05, beta = 0.95) {
    return `/* Enterprise CV-QKD Channel Excess Noise & Dynamic Shot Noise Calibration Guard (C-SEC-061) */
#include <stdint.h>
#include <stddef.h>

#define CV_QKD_MAX_EXCESS_NOISE_SNU ${maxExcessNoise}f  /* Maximum allowable excess noise (${(maxExcessNoise * 100).toFixed(0)}% SNU) */
#define CV_QKD_DEFAULT_BETA ${beta}f          /* Reverse reconciliation efficiency */

typedef struct {
    double calibrated_shot_noise; /* N_0: vacuum fluctuation variance */
    uint64_t last_calibration_ts;
    double max_excess_noise;
    double reconciliation_efficiency;
} cv_qkd_noise_calib_ctx_t;

static inline int cv_qkd_assert_noise_and_key_capacity(
    cv_qkd_noise_calib_ctx_t *ctx,
    double measured_vacuum_var,
    double channel_excess_noise,
    double mutual_info_i_ab,
    double holevo_bound_chi_be,
    double *out_secret_key_rate
) {
    /* 1. Dynamic Shot Noise Calibration Check */
    if (measured_vacuum_var <= 0.0) {
        return -1; /* CV_QKD_ABORT_UNCALIBRATED_SHOT_NOISE */
    }
    ctx->calibrated_shot_noise = measured_vacuum_var;

    /* 2. Channel Excess Noise Bound Assertion (xi <= xi_max) */
    if (channel_excess_noise > ctx->max_excess_noise || channel_excess_noise < 0.0) {
        return -2; /* CV_QKD_ABORT_EXCESSIVE_CHANNEL_NOISE */
    }

    /* 3. Asymptotic Secret Key Capacity Guard: K = beta * I(A;B) - chi(B;E) > 0 */
    double eff = ctx->reconciliation_efficiency > 0.0 ? ctx->reconciliation_efficiency : CV_QKD_DEFAULT_BETA;
    double secure_rate = eff * mutual_info_i_ab - holevo_bound_chi_be;
    if (secure_rate <= 0.0) {
        *out_secret_key_rate = 0.0;
        return -3; /* CV_QKD_ABORT_NEGATIVE_KEY_CAPACITY */
    }

    *out_secret_key_rate = secure_rate;
    return 0; /* Safe to proceed to slice reconciliation and privacy amplification */
}`;
  }

  synthesizeCvQkdLoMonitorGuard(expectedLoMw = 10.0, tolerance = 0.05, satVoltage = 2.0) {
    return this.synthesizeLoIntensityAndPhaseCompensationGuard(expectedLoMw, tolerance, satVoltage);
  }

  synthesizeExcessNoiseThresholdGuard(maxExcessNoise = 0.05, beta = 0.95) {
    return this.synthesizeExcessNoiseAndShotNoiseCalibrationGuard(maxExcessNoise, beta);
  }

  synthesizeSnuCalibrationRoutine(maxExcessNoise = 0.05, beta = 0.95) {
    return this.synthesizeExcessNoiseAndShotNoiseCalibrationGuard(maxExcessNoise, beta);
  }
}

export function runQkdSafetyAudit(ast, filePath, options = {}) {
  const engine = new QkdSafetyEngine(options);
  return engine.auditAll(ast, filePath, { options, filePath });
}

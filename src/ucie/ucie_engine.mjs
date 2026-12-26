// Enterprise Silicon Die-to-Die UCIe Chiplet Interconnect Safety Engine
// Specifications: Universal Chiplet Interconnect Express (UCIe 1.0 / 1.1 / 2.0) & DMTF SPDM 1.2 / 1.3
// Rules: C-SEC-062 (UCIe Link Unencrypted Aperture & Replay Defect) & C-SEC-063 (Multi-Die DICE Attestation Bypass)
// Pure Node.js ESM - Zero third-party runtime dependencies

import { UcieLinkEncryptionAuditor } from './ucie_link_encryption_auditor.mjs';
import { DieAttestationAuditor } from './die_attestation_auditor.mjs';
import {
  UcieProtocolType,
  UcieFlitFormat,
  UCIE_HARDWARE_CONSTANTS,
} from './ucie_types.mjs';

export class UcieSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.linkAuditor = new UcieLinkEncryptionAuditor(options);
    this.attestationAuditor = new DieAttestationAuditor(options);
  }

  /**
   * Run comprehensive UCIe chiplet hardware & link safety audit.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  audit(ast, filePath = 'anonymous.c', context = {}) {
    const linkResult = this.linkAuditor.auditLinkEncryptionAst(ast, filePath, context);
    const attResult = this.attestationAuditor.auditDieAttestationAst(ast, filePath, context);

    const findings = [...linkResult.findings, ...attResult.findings];
    findings.sort((a, b) => (a.line || 0) - (b.line || 0));

    const summary = {
      totalViolations: findings.length,
      linkEncryptionViolations: linkResult.summary.totalViolations,
      dieAttestationViolations: attResult.summary.totalViolations,
      unencryptedTransmits: linkResult.summary.unencryptedTransmits,
      epochRolloverExhaustions: linkResult.summary.epochRolloverExhaustions,
      replayOmissions: linkResult.summary.replayOmissions,
      macVerificationBypasses: linkResult.summary.macVerificationBypasses,
      attestationBypasses: attResult.summary.attestationBypasses,
      apertureOmissions: attResult.summary.apertureOmissions,
      debugUnlockExposures: attResult.summary.debugUnlockExposures,
      ucieAudited: linkResult.summary.ucieLinkAudited || attResult.summary.dieAttestationAudited,
      ucieProtocol: this.options.ucieProtocol || UcieProtocolType.ALL,
    };

    return {
      findings,
      summary,
    };
  }

  /**
   * Synthesize safe UCIe AES-GCM-256 authenticated flit transmission helper (C-SEC-062).
   */
  synthesizeUcieAuthenticatedFlitTransfer({
    flitFormat = UcieFlitFormat.FLIT_256B,
    maxSeq = UCIE_HARDWARE_CONSTANTS.MAX_FLIT_SEQ_BEFORE_ROLLOVER,
  } = {}) {
    const flitBytes = flitFormat === UcieFlitFormat.FLIT_68B ? 68 : 256;
    return `/* Enterprise Silicon UCIe Authenticated Flit Transmit Routine (C-SEC-062) */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define UCIE_FLIT_BYTES ${flitBytes}
#define UCIE_AES_GCM_TAG_BYTES 16
#define UCIE_MAX_FLIT_SEQ 0x${maxSeq.toString(16)}U

typedef struct {
    uint8_t payload[UCIE_FLIT_BYTES];
    uint8_t tag[UCIE_AES_GCM_TAG_BYTES];
    uint32_t seq_num;
    uint16_t key_epoch;
} ucie_secured_flit_t;

typedef struct {
    void* d2d_adapter_regs;
    uint32_t current_seq;
    uint16_t current_epoch;
    uint8_t session_key[32];
    bool link_encryption_enabled;
} ucie_link_dev_t;

extern int ucie_hardware_gcm_encrypt(const uint8_t* key, uint32_t iv, const void* src, void* dst, size_t len, uint8_t* tag);
extern int ucie_key_epoch_rollover(ucie_link_dev_t* dev);
extern int d2d_phy_transmit(ucie_link_dev_t* dev, const ucie_secured_flit_t* flit);

/**
 * Transmit UCIe flit with verified AES-GCM-256 and sequence rollover protection.
 */
static inline int ucie_safe_send_authenticated_flit(ucie_link_dev_t* dev, const uint8_t* plain_data) {
    if (!dev || !plain_data) return -1;
    if (!dev->link_encryption_enabled) return -2; // Refuse unencrypted transmission

    // Check sequence counter rollover limit before transmit
    if (dev->current_seq >= UCIE_MAX_FLIT_SEQ) {
        if (ucie_key_epoch_rollover(dev) != 0) {
            return -3; // Abort: key rollover failed, prevent IV exhaustion
        }
        dev->current_seq = 0;
    }

    ucie_secured_flit_t out_flit;
    out_flit.seq_num = dev->current_seq++;
    out_flit.key_epoch = dev->current_epoch;

    // Encrypt payload and compute MAC authentication tag
    if (ucie_hardware_gcm_encrypt(dev->session_key, out_flit.seq_num, plain_data, out_flit.payload, UCIE_FLIT_BYTES, out_flit.tag) != 0) {
        return -4;
    }

    return d2d_phy_transmit(dev, &out_flit);
}`;
  }

  /**
   * Synthesize verified multi-die SPDM/DICE attestation handshake helper (C-SEC-063).
   */
  synthesizeVerifiedDieAttestationHandshake() {
    return `/* Enterprise Multi-Die DICE/SPDM Attestation Handshake Routine (C-SEC-063) */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define SPDM_MAX_MEASUREMENT_SIZE 64
#define DICE_CERT_CHAIN_DIGEST_LEN 48

typedef struct {
    uint8_t die_id;
    uint8_t expected_cert_digest[DICE_CERT_CHAIN_DIGEST_LEN];
    uint8_t active_measurements[SPDM_MAX_MEASUREMENT_SIZE];
    bool is_attested;
} ucie_peer_die_t;

extern int spdm_get_measurements(uint8_t die_id, uint8_t* out_measurement, size_t max_len);
extern int dice_verify_chain(uint8_t die_id, const uint8_t* expected_digest);
extern int spdm_challenge(uint8_t die_id);
extern int ucie_activate_die_channel(uint8_t die_id);

/**
 * Perform cryptographic mutual attestation before activating chiplet link channel.
 */
static inline int ucie_safe_establish_die_link(ucie_peer_die_t* peer) {
    if (!peer) return -1;

    // 1. Verify DICE Certificate Chain Root of Trust
    if (dice_verify_chain(peer->die_id, peer->expected_cert_digest) != 0) {
        peer->is_attested = false;
        return -2; // Untrusted peer die certificate
    }

    // 2. Fetch and assert runtime firmware measurements
    if (spdm_get_measurements(peer->die_id, peer->active_measurements, SPDM_MAX_MEASUREMENT_SIZE) != 0) {
        peer->is_attested = false;
        return -3; // Measurement retrieval failure
    }

    // 3. Challenge peer nonce freshness
    if (spdm_challenge(peer->die_id) != 0) {
        peer->is_attested = false;
        return -4; // Challenge response verification failed
    }

    peer->is_attested = true;
    return ucie_activate_die_channel(peer->die_id);
}`;
  }

  /**
   * Synthesize cross-chiplet DMA aperture isolation and JTAG fuse guard (C-SEC-063).
   */
  synthesizeCrossChipletApertureIsolationGuard() {
    return `/* Enterprise Cross-Chiplet DMA Aperture Isolation & JTAG Security Guard (C-SEC-063) */
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    uint64_t aperture_base;
    uint64_t aperture_limit;
    uint32_t allowed_die_mask;
    bool is_locked;
} ucie_dma_aperture_t;

extern bool is_fuse_blown(uint32_t fuse_idx);
extern bool is_security_locked(void);
extern int d2d_aperture_program_registers(const ucie_dma_aperture_t* ap);

/**
 * Configure cross-chiplet DMA window with strict Die-ID filtering and JTAG fuse verification.
 */
static inline int ucie_safe_configure_dma_aperture(ucie_dma_aperture_t* ap, uint64_t base, uint64_t limit, uint32_t allowed_dies) {
    if (!ap || base >= limit) return -1;

    // Assert hardware production security fuses are burned and debug interfaces disabled
    if (!is_security_locked() || !is_fuse_blown(0 /* PROD_DEBUG_DISABLE_FUSE */)) {
        return -2; // Security fuse unblown: deny DMA aperture configuration
    }

    ap->aperture_base = base;
    ap->aperture_limit = limit;
    ap->allowed_die_mask = allowed_dies; // Only explicitly permitted die IDs may issue transactions
    ap->is_locked = true;

    return d2d_aperture_program_registers(ap);
}`;
  }
}

/**
 * Convenience function to run standalone UCIe safety audit.
 */
export function runUcieSafetyAudit(ast, filePath = 'anonymous.c', options = {}) {
  const engine = new UcieSafetyEngine(options);
  return engine.audit(ast, filePath, { options });
}

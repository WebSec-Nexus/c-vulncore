// Enterprise Hardware Root-of-Trust (RoT) Subsystem: Coordinator & Remediation Synthesizer
// Coordinates SPI/I3C/eSPI/MCTP-SPDM Bus Cryptographic Audits, TPM 2.0 Command State Verification, and C11 Synthesis
// Pure Node.js ESM - Zero third-party runtime dependencies

import { BusCryptoAuditor, BusProtocolType, BusCryptoFindingType } from './bus_crypto_auditor.mjs';
import { TpmStateAuditor, TpmCommandPhase, TpmStateFindingType } from './tpm_state_auditor.mjs';

const PROTOCOL_SYNTHESIS_CONFIG = {
  spi: {
    label: 'SPI',
    txCall: 'spi_sync(bus_dev, &msg)',
    rxCall: 'spi_recv_frame(bus_dev, rx_dma_buf, &rx_len)',
    encryptCall: 'aes_gcm_encrypt(ctx->bus_key, ctx->nonce, tx_plain, plain_len, tx_dma_buf, &tx_len)',
    statusMask: 'ROT_TAMPER_STS | spi_status',
    setupTx: '    struct spi_message msg;\n    spi_message_init(&msg);\n    spi_message_add_buf(&msg, tx_dma_buf, tx_len);',
  },
  i3c: {
    label: 'I3C',
    txCall: 'i3c_device_do_priv_xfers(bus_dev, &xfer, 1)',
    rxCall: 'i3c_recv_frame(bus_dev, rx_dma_buf, &rx_len)',
    encryptCall: 'aes_gcm_encrypt(ctx->bus_key, ctx->nonce, tx_plain, plain_len, tx_dma_buf, &tx_len)',
    statusMask: 'ROT_TAMPER_STS | I3C_ERR',
    setupTx: '    struct i3c_priv_xfer xfer;\n    memset(&xfer, 0, sizeof(xfer));\n    xfer.len = (uint16_t)tx_len;\n    xfer.data_out = tx_dma_buf;',
  },
  espi: {
    label: 'eSPI',
    txCall: 'espi_oob_tx(bus_dev, tx_dma_buf, tx_len)',
    rxCall: 'rot_recv_frame(bus_dev, rx_dma_buf, &rx_len)',
    encryptCall: 'aes_gcm_encrypt(ctx->bus_key, ctx->nonce, tx_plain, plain_len, tx_dma_buf, &tx_len)',
    statusMask: 'ROT_TAMPER_STS | TPM_STS',
    setupTx: '    /* eSPI OOB authenticated channel framing */',
  },
  mctp_spdm: {
    label: 'MCTP/SPDM',
    txCall: 'mctp_i3c_tx(bus_dev, tx_dma_buf, tx_len)',
    rxCall: 'spdm_recv_frame(bus_dev, rx_dma_buf, &rx_len)',
    encryptCall: 'spdm_secured_message(ctx->spdm_ctx, tx_plain, plain_len, tx_dma_buf, &tx_len)',
    statusMask: 'ROT_TAMPER_STS | I3C_ERR',
    setupTx: '    /* SPDM secured MCTP-over-I3C session framing */',
  },
};

export class RotSafetyEngine {
  constructor(options = {}) {
    this.options = options;
    this.busAuditor = new BusCryptoAuditor(options);
    this.tpmAuditor = new TpmStateAuditor(options);
  }

  /**
   * Detect Hardware Root-of-Trust bus protocol from AST and source text.
   * @param {object} ast
   * @param {string} sourceText
   * @returns {string|null}
   */
  detectProtocol(ast, sourceText = '') {
    return this.busAuditor.detectBusProtocol(ast, sourceText) || BusProtocolType.GENERIC_BUS;
  }

  /**
   * Coordinate SPI/I3C Bus Cryptographic Interceptor and TPM 2.0 Command State audits.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditAll(ast, filePath = 'anonymous.c', context = {}) {
    const busResult = this.busAuditor.auditBusCryptoAst(ast, filePath, context);
    const tpmResult = this.tpmAuditor.auditTpmStateAst(ast, filePath, context);

    const findings = [...busResult.findings, ...tpmResult.findings];
    findings.sort((a, b) => (a.line || 0) - (b.line || 0));

    const summary = {
      rotAudited: true,
      detectedProtocol: busResult.summary.detectedProtocol,
      totalViolations: findings.length,
      busCrypto: busResult.summary,
      tpmState: tpmResult.summary,
    };

    return { findings, summary };
  }

  /**
   * Synthesize idiomatic, compilable C11 authenticated & encrypted SPI/I3C RoT bus transfer
   * with monotonic seq_num anti-replay guard, MAX_BUS_FRAME length validation,
   * physical tamper status checks, and memset_s/volatile buffer zeroization. (C-SEC-054)
   * @param {string} protocol
   * @returns {string}
   */
  synthesizeAuthenticatedSpiTransfer(protocol = 'spi') {
    const key = String(protocol || 'spi').toLowerCase().replace(/[^a-z0-9_]/g, '_');
    const cfg = PROTOCOL_SYNTHESIS_CONFIG[key] || PROTOCOL_SYNTHESIS_CONFIG.spi;

    return `/* Hardware Root-of-Trust Authenticated & Encrypted ${cfg.label} Bus Transfer (C-SEC-054) */
#define __STDC_WANT_LIB_EXT1__ 1
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>

#define MAX_BUS_FRAME 1024u
#define ROT_HMAC_TAG_LEN 32u

typedef struct {
    uint32_t magic;
    uint64_t seq_num;
    uint16_t payload_len;
    uint8_t hmac_tag[ROT_HMAC_TAG_LEN];
} rot_bus_frame_hdr_t;

typedef struct {
    uint64_t last_seq_num;
    uint8_t bus_key[32];
    uint8_t hmac_key[32];
    uint8_t nonce[12];
    void *spdm_ctx;
} rot_bus_session_t;

static inline void rot_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(__STDC_LIB_EXT1__)
    memset_s(ptr, len, 0, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

int rot_authenticated_${key}_transfer(
    void *bus_dev,
    rot_bus_session_t *ctx,
    const uint8_t *tx_plain,
    size_t plain_len,
    uint8_t *rx_out,
    size_t *rx_out_len
) {
    uint8_t tx_dma_buf[MAX_BUS_FRAME];
    uint8_t rx_dma_buf[MAX_BUS_FRAME];
    size_t tx_len = 0;
    size_t rx_len = 0;
    int rc = 0;

    if (!bus_dev || !ctx || !tx_plain || !rx_out || !rx_out_len) {
        return -EINVAL;
    }

    /* 1. Strict frame length validation before bus DMA allocation/copy */
    if (plain_len == 0 || plain_len > MAX_BUS_FRAME - sizeof(rot_bus_frame_hdr_t)) {
        return -EMSGSIZE;
    }

    /* 2. Check hardware physical tamper and bus status registers */
    if ((rot_read_status(bus_dev) & (${cfg.statusMask})) != 0) {
        return -EIO;
    }

    /* 3. Encrypt payload via AEAD / SPDM before transmitting over physical bus */
    rc = ${cfg.encryptCall};
    if (rc < 0 || tx_len > MAX_BUS_FRAME) {
        rot_secure_zero(tx_dma_buf, sizeof(tx_dma_buf));
        return -EIO;
    }

${cfg.setupTx}
    rc = ${cfg.txCall};
    if (rc < 0) {
        rot_secure_zero(tx_dma_buf, sizeof(tx_dma_buf));
        return rc;
    }

    /* 4. Receive response frame and enforce frame length validation + HMAC verification */
    rc = ${cfg.rxCall};
    if (rc < 0 || rx_len < sizeof(rot_bus_frame_hdr_t) || rx_len > MAX_BUS_FRAME) {
        rot_secure_zero(tx_dma_buf, sizeof(tx_dma_buf));
        rot_secure_zero(rx_dma_buf, sizeof(rx_dma_buf));
        return -EPROTO;
    }

    const rot_bus_frame_hdr_t *hdr = (const rot_bus_frame_hdr_t *)rx_dma_buf;
    if ((size_t)hdr->payload_len > rx_len - sizeof(rot_bus_frame_hdr_t)) {
        rc = -EMSGSIZE;
        goto cleanup;
    }

    /* 5. Monotonic anti-replay sequence verification */
    if (hdr->seq_num <= ctx->last_seq_num) {
        rc = -EACCES;
        goto cleanup;
    }

    /* 6. Constant-time HMAC-SHA256 verification of frame integrity */
    if (hmac_verify(ctx->hmac_key, rx_dma_buf, rx_len - ROT_HMAC_TAG_LEN, hdr->hmac_tag) != 0) {
        rc = -EACCES;
        goto cleanup;
    }

    ctx->last_seq_num = hdr->seq_num;
    memcpy(rx_out, rx_dma_buf + sizeof(rot_bus_frame_hdr_t), hdr->payload_len);
    *rx_out_len = hdr->payload_len;
    rc = 0;

cleanup:
    /* 7. Deterministic scrubbing of sensitive bus DMA scratch buffers */
    rot_secure_zero(tx_dma_buf, sizeof(tx_dma_buf));
    rot_secure_zero(rx_dma_buf, sizeof(rx_dma_buf));
    return rc;
}`;
  }

  /**
   * Synthesize complete, idiomatic, compilable C11 TPM 2.0 Policy-Authorized Quote sequence:
   * CSPRNG qualifying nonce -> Esys_CreatePrimary -> Esys_StartAuthSession (AES-128-CFB) ->
   * Esys_VerifySignature -> Esys_PolicyAuthorize -> Esys_Quote -> const_time_memeq ->
   * deterministic Esys_FlushContext cleanup. (C-SEC-055)
   * @returns {string}
   */
  synthesizeVerifiedTpmPolicyQuoteSequence() {
    return `/* TPM 2.0 Verified Policy-Authorized Quote Sequence with Deterministic Handle Cleanup (C-SEC-055) */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/random.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>

int tpm_verified_policy_quote_sequence(
    ESYS_CONTEXT *esys_ctx,
    ESYS_TR signing_pub_handle,
    const TPM2B_DIGEST *approved_policy,
    const TPM2B_NONCE *policy_ref,
    const TPM2B_NAME *key_sign_name,
    const TPM2B_DIGEST *policy_digest,
    const TPMT_SIGNATURE *policy_sig,
    TPM2B_ATTEST **out_quoted,
    TPMT_SIGNATURE **out_signature
) {
    TSS2_RC rc = TSS2_RC_SUCCESS;
    ESYS_TR primary_handle = ESYS_TR_NONE;
    ESYS_TR session_handle = ESYS_TR_NONE;
    TPM2B_DATA qualifyingData;
    uint8_t expected_nonce[32];
    TPMT_TK_VERIFIED *checkTicket = NULL;
    TPM2B_ATTEST *quoted = NULL;
    TPMT_SIGNATURE *signature = NULL;
    TPMT_SYM_DEF sym_def;
    TPM2B_PUBLIC inPublic;
    TPM2B_SENSITIVE_CREATE inSensitive;
    TPM2B_DATA outsideInfo;
    TPML_PCR_SELECTION creationPCR;
    TPMT_SIG_SCHEME inScheme;
    TPML_PCR_SELECTION pcrSelection;
    TPMS_ATTEST attest;
    size_t offset = 0;

    if (!esys_ctx || !approved_policy || !policy_digest || !policy_sig || !out_quoted || !out_signature) {
        return -1;
    }

    memset(&qualifyingData, 0, sizeof(qualifyingData));
    memset(&sym_def, 0, sizeof(sym_def));
    memset(&inPublic, 0, sizeof(inPublic));
    memset(&inSensitive, 0, sizeof(inSensitive));
    memset(&outsideInfo, 0, sizeof(outsideInfo));
    memset(&creationPCR, 0, sizeof(creationPCR));
    memset(&inScheme, 0, sizeof(inScheme));
    memset(&pcrSelection, 0, sizeof(pcrSelection));

    /* 1. Generate CSPRNG qualifying nonce to bind quote freshness */
    if (getrandom(expected_nonce, sizeof(expected_nonce), 0) != (ssize_t)sizeof(expected_nonce)) {
        return -1;
    }
    qualifyingData.size = (UINT16)sizeof(expected_nonce);
    memcpy(qualifyingData.buffer, expected_nonce, sizeof(expected_nonce));

    /* 2. Create primary AK/EK under Owner hierarchy (never TPM2_RH_NULL) */
    rc = Esys_CreatePrimary(
        esys_ctx,
        ESYS_TR_RH_OWNER,
        ESYS_TR_PASSWORD,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        &inSensitive,
        &inPublic,
        &outsideInfo,
        &creationPCR,
        &primary_handle,
        NULL,
        NULL,
        NULL,
        NULL
    );
    if (rc != TSS2_RC_SUCCESS) {
        goto cleanup;
    }

    /* 3. Start AES-128-CFB parameter-encrypted TPM2_SE_POLICY session */
    sym_def.algorithm = TPM2_ALG_AES;
    sym_def.keyBits.aes = 128;
    sym_def.mode.aes = TPM2_ALG_CFB;
    rc = Esys_StartAuthSession(
        esys_ctx,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        NULL,
        TPM2_SE_POLICY,
        &sym_def,
        TPM2_ALG_SHA256,
        &session_handle
    );
    if (rc != TSS2_RC_SUCCESS) {
        goto cleanup;
    }

    rc = Esys_TRSess_SetAttributes(
        esys_ctx,
        session_handle,
        TPMA_SESSION_ENCRYPT | TPMA_SESSION_DECRYPT,
        TPMA_SESSION_ENCRYPT | TPMA_SESSION_DECRYPT
    );
    if (rc != TSS2_RC_SUCCESS) {
        goto cleanup;
    }

    /* 4. Cryptographically verify signed policy digest to obtain TPMT_TK_VERIFIED ticket */
    rc = Esys_VerifySignature(
        esys_ctx,
        signing_pub_handle,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        policy_digest,
        policy_sig,
        &checkTicket
    );
    if (rc != TSS2_RC_SUCCESS) {
        goto cleanup;
    }

    /* 5. Authorize policy execution using TPM-verified checkTicket */
    rc = Esys_PolicyAuthorize(
        esys_ctx,
        session_handle,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        approved_policy,
        policy_ref,
        key_sign_name,
        checkTicket
    );
    if (rc != TSS2_RC_SUCCESS) {
        goto cleanup;
    }

    /* 6. Execute policy-bound TPM2_Quote with CSPRNG qualifying nonce */
    inScheme.scheme = TPM2_ALG_RSASSA;
    rc = Esys_Quote(
        esys_ctx,
        primary_handle,
        session_handle,
        ESYS_TR_NONE,
        ESYS_TR_NONE,
        &qualifyingData,
        &inScheme,
        &pcrSelection,
        &quoted,
        &signature
    );
    if (rc != TSS2_RC_SUCCESS) {
        goto cleanup;
    }

    /* 7. Unmarshal and constant-time verify returned attest.extraData against challenge nonce */
    rc = Tss2_MU_TPMS_ATTEST_Unmarshal(quoted->attestationData, quoted->size, &offset, &attest);
    if (rc != TSS2_RC_SUCCESS) {
        goto cleanup;
    }
    if (attest.extraData.size != sizeof(expected_nonce) ||
        const_time_memeq(attest.extraData.buffer, expected_nonce, sizeof(expected_nonce)) != 0) {
        rc = TSS2_ESYS_RC_GENERAL_FAILURE;
        goto cleanup;
    }

    *out_quoted = quoted;
    *out_signature = signature;
    quoted = NULL;
    signature = NULL;
    rc = TSS2_RC_SUCCESS;

cleanup:
    if (checkTicket != NULL) Esys_Free(checkTicket);
    if (quoted != NULL) Esys_Free(quoted);
    if (signature != NULL) Esys_Free(signature);
    if (session_handle != ESYS_TR_NONE) Esys_FlushContext(esys_ctx, session_handle);
    if (primary_handle != ESYS_TR_NONE) Esys_FlushContext(esys_ctx, primary_handle);
    return (int)rc;
}`;
  }
}

/**
 * Convenience wrapper for one-off Hardware Root-of-Trust safety audit.
 * @param {object} ast
 * @param {string} filePath
 * @param {object} options
 * @param {object} context
 * @returns {{ findings: object[], summary: object }}
 */
export function runRotSafetyAudit(ast, filePath = 'anonymous.c', options = {}, context = {}) {
  const engine = new RotSafetyEngine(options);
  return engine.auditAll(ast, filePath, context);
}

export {
  BusProtocolType,
  BusCryptoFindingType,
  BusCryptoAuditor,
  TpmCommandPhase,
  TpmStateFindingType,
  TpmStateAuditor,
};

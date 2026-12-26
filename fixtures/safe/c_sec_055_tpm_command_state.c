// Test Fixture: Safe against C-SEC-055 (CSPRNG Quote Nonce, Verified PolicyAuthorize, Ordered TPM State & FlushContext Cleanup)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#define TPM2_RC_SUCCESS        0x00000000U
#define ESYS_TR_NONE           0x00000FFFU
#define ESYS_TR_PASSWORD       0x00000FFEU
#define ESYS_TR_RH_OWNER       0x40000001U
#define TPM2_SE_POLICY         0x01U
#define TPM2_ALG_SHA256        0x000BU
#define TPMA_SESSION_ENCRYPT   0x00000040U

struct esys_context {
    uint32_t reserved;
};
typedef struct esys_context ESYS_CONTEXT;
typedef uint32_t ESYS_TR;
typedef uint32_t TSS2_RC;
typedef uint8_t TPM2_SE;
typedef uint16_t TPM2_ALG_ID;
typedef uint32_t TPMA_SESSION;

struct tpm2b_data {
    uint16_t size;
    uint8_t buffer[64];
};
typedef struct tpm2b_data TPM2B_DATA;

struct tpm2b_digest {
    uint16_t size;
    uint8_t buffer[64];
};
typedef struct tpm2b_digest TPM2B_DIGEST;
typedef struct tpm2b_digest TPM2B_NONCE;

struct tpm2b_name {
    uint16_t size;
    uint8_t name[68];
};
typedef struct tpm2b_name TPM2B_NAME;

struct tpm2b_public {
    uint16_t size;
    uint8_t data[256];
};
typedef struct tpm2b_public TPM2B_PUBLIC;

struct tpm2b_sensitive_create {
    uint16_t size;
    uint8_t data[128];
};
typedef struct tpm2b_sensitive_create TPM2B_SENSITIVE_CREATE;

struct tpm2b_creation_data {
    uint16_t size;
    uint8_t data[256];
};
typedef struct tpm2b_creation_data TPM2B_CREATION_DATA;

struct tpmt_tk_creation {
    uint16_t tag;
    uint32_t hierarchy;
    TPM2B_DIGEST digest;
};
typedef struct tpmt_tk_creation TPMT_TK_CREATION;

struct tpmt_tk_verified {
    uint16_t tag;
    uint32_t hierarchy;
    TPM2B_DIGEST digest;
};
typedef struct tpmt_tk_verified TPMT_TK_VERIFIED;

struct tpmt_sig_scheme {
    TPM2_ALG_ID scheme;
};
typedef struct tpmt_sig_scheme TPMT_SIG_SCHEME;

struct tpml_pcr_selection {
    uint32_t count;
    uint32_t pcr_mask[4];
};
typedef struct tpml_pcr_selection TPML_PCR_SELECTION;

struct tpmt_signature {
    TPM2_ALG_ID sigAlg;
    uint8_t raw[256];
};
typedef struct tpmt_signature TPMT_SIGNATURE;

struct tpmt_sym_def {
    TPM2_ALG_ID algorithm;
    uint16_t keyBits;
};
typedef struct tpmt_sym_def TPMT_SYM_DEF;

struct tpm2b_attest {
    uint16_t size;
    TPM2B_DATA extraData;
    uint8_t attestationData[256];
};
typedef struct tpm2b_attest TPM2B_ATTEST;

extern TSS2_RC Esys_GetRandom(
    ESYS_CONTEXT *esysContext,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    uint16_t bytesRequested, TPM2B_DIGEST **randomBytes
);
extern TSS2_RC Esys_CreatePrimary(
    ESYS_CONTEXT *esysContext, ESYS_TR primaryHandle,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    const TPM2B_SENSITIVE_CREATE *inSensitive, const TPM2B_PUBLIC *inPublic,
    const TPM2B_DATA *outsideInfo, const TPML_PCR_SELECTION *creationPCR,
    ESYS_TR *objectHandle, TPM2B_PUBLIC **outPublic,
    TPM2B_CREATION_DATA **creationData, TPM2B_DIGEST **creationHash,
    TPMT_TK_CREATION **creationTicket
);
extern TSS2_RC Esys_StartAuthSession(
    ESYS_CONTEXT *esysContext, ESYS_TR tpmKey, ESYS_TR bind,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    const TPM2B_NONCE *nonceCaller, TPM2_SE sessionType,
    const TPMT_SYM_DEF *symmetric, TPM2_ALG_ID authHash,
    ESYS_TR *sessionHandle
);
extern TSS2_RC Esys_TRSess_SetAttributes(
    ESYS_CONTEXT *esysContext, ESYS_TR session,
    TPMA_SESSION flags, TPMA_SESSION mask
);
extern TSS2_RC Esys_VerifySignature(
    ESYS_CONTEXT *esysContext, ESYS_TR keyHandle,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    const TPM2B_DIGEST *digest, const TPMT_SIGNATURE *signature,
    TPMT_TK_VERIFIED **validation
);
extern TSS2_RC Esys_PolicyPCR(
    ESYS_CONTEXT *esysContext, ESYS_TR policySession,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    const TPM2B_DIGEST *pcrDigest, const TPML_PCR_SELECTION *pcrs
);
extern TSS2_RC Esys_PolicyAuthorize(
    ESYS_CONTEXT *esysContext, ESYS_TR policySession,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    const TPM2B_DIGEST *approvedPolicy, const TPM2B_NONCE *policyRef,
    const TPM2B_NAME *keySign, const TPMT_TK_VERIFIED *checkTicket
);
extern TSS2_RC Esys_Quote(
    ESYS_CONTEXT *esysContext, ESYS_TR signHandle,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    const TPM2B_DATA *qualifyingData, const TPMT_SIG_SCHEME *inScheme,
    const TPML_PCR_SELECTION *PCRselect, TPM2B_ATTEST **quoted,
    TPMT_SIGNATURE **signature
);
extern TSS2_RC Esys_FlushContext(ESYS_CONTEXT *esysContext, ESYS_TR flushHandle);
extern int const_time_memeq(const void *a, const void *b, size_t len);

// Safe TPM 2.0 policy-authorized quote lifecycle with fresh entropy, constant-time extraData check, and handle flush
int tpm_attested_policy_quote_safe(
    ESYS_CONTEXT *ctx,
    ESYS_TR ak_handle,
    ESYS_TR policy_pubkey_handle,
    const TPM2B_SENSITIVE_CREATE *in_sens,
    const TPM2B_PUBLIC *in_pub,
    const TPM2B_DIGEST *approved_policy,
    const TPM2B_NONCE *policy_ref,
    const TPM2B_NAME *key_sign,
    const TPMT_SIGNATURE *policy_sig,
    const TPM2B_DIGEST *pcr_digest,
    const TPML_PCR_SELECTION *pcr_select
) {
    if (!ctx || !in_sens || !in_pub || !approved_policy || !policy_ref || !key_sign || !policy_sig || !pcr_digest || !pcr_select) {
        return -1;
    }

    TPM2B_DIGEST *rand_bytes = NULL;
    TSS2_RC rc = Esys_GetRandom(ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, 32U, &rand_bytes);
    if (rc != TPM2_RC_SUCCESS || !rand_bytes || rand_bytes->size < 32U || rand_bytes->size > 64U) {
        return -2;
    }

    TPM2B_DATA qualifying_nonce;
    memset(&qualifying_nonce, 0, sizeof(qualifying_nonce));
    if (rand_bytes->size > sizeof(qualifying_nonce.buffer)) {
        return -2;
    }
    memcpy(qualifying_nonce.buffer, rand_bytes->buffer, rand_bytes->size);
    qualifying_nonce.size = rand_bytes->size;

    TPM2B_DATA outside_info = { 0, {0} };
    TPML_PCR_SELECTION creation_pcr = { 0, {0} };
    ESYS_TR primary_handle = ESYS_TR_NONE;
    rc = Esys_CreatePrimary(
        ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
        in_sens, in_pub, &outside_info, &creation_pcr,
        &primary_handle, NULL, NULL, NULL, NULL
    );
    if (rc != TPM2_RC_SUCCESS || primary_handle == ESYS_TR_NONE) {
        return -3;
    }

    TPMT_SYM_DEF symmetric = { TPM2_ALG_SHA256, 128 };
    ESYS_TR session_handle = ESYS_TR_NONE;
    rc = Esys_StartAuthSession(
        ctx, primary_handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, TPM2_SE_POLICY, &symmetric, TPM2_ALG_SHA256, &session_handle
    );
    if (rc != TPM2_RC_SUCCESS || session_handle == ESYS_TR_NONE) {
        Esys_FlushContext(ctx, primary_handle);
        return -4;
    }

    rc = Esys_TRSess_SetAttributes(ctx, session_handle, TPMA_SESSION_ENCRYPT, TPMA_SESSION_ENCRYPT);
    if (rc != TPM2_RC_SUCCESS) {
        Esys_FlushContext(ctx, session_handle);
        Esys_FlushContext(ctx, primary_handle);
        return -5;
    }

    TPMT_TK_VERIFIED *check_ticket;
    rc = Esys_VerifySignature(
        ctx, policy_pubkey_handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        approved_policy, policy_sig, &check_ticket
    );
    if (rc != TPM2_RC_SUCCESS || !check_ticket) {
        Esys_FlushContext(ctx, session_handle);
        Esys_FlushContext(ctx, primary_handle);
        return -6;
    }

    rc = Esys_PolicyPCR(
        ctx, session_handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        pcr_digest, pcr_select
    );
    if (rc != TPM2_RC_SUCCESS) {
        Esys_FlushContext(ctx, session_handle);
        Esys_FlushContext(ctx, primary_handle);
        return -7;
    }

    rc = Esys_PolicyAuthorize(
        ctx, session_handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        approved_policy, policy_ref, key_sign, check_ticket
    );
    if (rc != TPM2_RC_SUCCESS) {
        Esys_FlushContext(ctx, session_handle);
        Esys_FlushContext(ctx, primary_handle);
        return -8;
    }

    TPMT_SIG_SCHEME in_scheme = { TPM2_ALG_SHA256 };
    TPM2B_ATTEST *quoted = NULL;
    TPMT_SIGNATURE *quote_sig = NULL;
    rc = Esys_Quote(
        ctx, ak_handle, session_handle, ESYS_TR_NONE, ESYS_TR_NONE,
        &qualifying_nonce, &in_scheme, pcr_select, &quoted, &quote_sig
    );
    if (rc != TPM2_RC_SUCCESS || !quoted) {
        Esys_FlushContext(ctx, session_handle);
        Esys_FlushContext(ctx, primary_handle);
        return -9;
    }

    if (quoted->extraData.size != qualifying_nonce.size ||
        const_time_memeq(quoted->extraData.buffer, qualifying_nonce.buffer, qualifying_nonce.size) == 0) {
        Esys_FlushContext(ctx, session_handle);
        Esys_FlushContext(ctx, primary_handle);
        return -10;
    }

    Esys_FlushContext(ctx, session_handle);
    Esys_FlushContext(ctx, primary_handle);
    return 0;
}

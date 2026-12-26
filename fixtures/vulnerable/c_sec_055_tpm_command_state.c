// Test Fixture: Vulnerable to C-SEC-055 (TPM 2.0 Command State Desync, Stale Quote Nonce, Unverified Policy & Handle Leak)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#define TPM2_RC_SUCCESS        0x00000000U
#define ESYS_TR_NONE           0x00000FFFU
#define ESYS_TR_PASSWORD       0x00000FFEU
#define ESYS_TR_RH_OWNER       0x40000001U
#define ESYS_TR_RH_NULL        0x40000007U
#define TPM2_RH_NULL           0x40000007U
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

struct tpm2b_sensitive_data {
    uint16_t size;
    uint8_t buffer[128];
};
typedef struct tpm2b_sensitive_data TPM2B_SENSITIVE_DATA;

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
extern TSS2_RC Esys_Unseal(
    ESYS_CONTEXT *esysContext, ESYS_TR itemHandle,
    ESYS_TR shandle1, ESYS_TR shandle2, ESYS_TR shandle3,
    TPM2B_SENSITIVE_DATA **outData
);
extern TSS2_RC Esys_FlushContext(ESYS_CONTEXT *esysContext, ESYS_TR flushHandle);

// 1. Stale hardcoded qualifying nonce in Esys_Quote without const_time_memeq on quoted->extraData
int tpm_quote_stale_nonce(ESYS_CONTEXT *ctx, ESYS_TR ak_handle, const TPML_PCR_SELECTION *pcr_select) {
    // Vulnerable: Hardcoded static qualifying nonce allows offline quote replay attacks
    TPM2B_DATA static_qualifying_nonce = { 8, {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08} };
    TPMT_SIG_SCHEME in_scheme = { TPM2_ALG_SHA256 };
    TPM2B_ATTEST *quoted = NULL;
    TPMT_SIGNATURE *signature = NULL;

    TSS2_RC rc = Esys_Quote(
        ctx, ak_handle, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
        &static_qualifying_nonce, &in_scheme, pcr_select, &quoted, &signature
    );
    if (rc != TPM2_RC_SUCCESS || !quoted) {
        return -1;
    }

    // Vulnerable: Missing const_time_memeq verification of quoted->extraData against challenge nonce
    if (quoted->extraData.size == 0U) {
        return -2;
    }
    return 0;
}

// 2. TPM 2.0 state desynchronization: ESYS_TR_RH_NULL hierarchy, unchecked rc, and unseal without policy
int tpm_state_desync_unseal(
    ESYS_CONTEXT *ctx,
    ESYS_TR sealed_obj_handle,
    ESYS_TR policy_session,
    const TPM2B_SENSITIVE_CREATE *in_sens,
    const TPM2B_PUBLIC *in_pub
) {
    TPM2B_DATA outside_info = { 0, {0} };
    TPML_PCR_SELECTION creation_pcr = { 0, {0} };
    ESYS_TR primary_handle = ESYS_TR_NONE;
    TPM2B_SENSITIVE_DATA *unsealed_data = NULL;

    // Vulnerable: Executing Esys_CreatePrimary with ESYS_TR_RH_NULL and ignoring return code
    Esys_CreatePrimary(
        ctx, ESYS_TR_RH_NULL, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
        in_sens, in_pub, &outside_info, &creation_pcr,
        &primary_handle, NULL, NULL, NULL, NULL
    );

    // Vulnerable: Calling Esys_Unseal without prior Esys_PolicyAuthorize/Esys_PolicyPCR and unchecked rc
    Esys_Unseal(ctx, sealed_obj_handle, policy_session, ESYS_TR_NONE, ESYS_TR_NONE, &unsealed_data);
    Esys_FlushContext(ctx, primary_handle);
    return (unsealed_data != NULL) ? 0 : -1;
}

// 3. Esys_PolicyAuthorize invoked with zeroed/unverified TPMT_TK_VERIFIED checkTicket (no Esys_VerifySignature)
int tpm_policy_authorize_unverified_ticket(
    ESYS_CONTEXT *ctx,
    ESYS_TR policy_session,
    const TPM2B_DIGEST *approved_policy,
    const TPM2B_NONCE *policy_ref,
    const TPM2B_NAME *key_sign
) {
    TPMT_TK_VERIFIED checkTicket;
    memset(&checkTicket, 0, sizeof(checkTicket));

    // Vulnerable: Invoking Esys_PolicyAuthorize with zeroed checkTicket without Esys_VerifySignature
    TSS2_RC rc = Esys_PolicyAuthorize(
        ctx, policy_session, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        approved_policy, policy_ref, key_sign, &checkTicket
    );
    if (rc != TPM2_RC_SUCCESS) {
        return -1;
    }
    return 0;
}

// 4. TPM handle leak: Esys_CreatePrimary and Esys_StartAuthSession returning without Esys_FlushContext
int tpm_session_handle_leak(
    ESYS_CONTEXT *ctx,
    const TPM2B_SENSITIVE_CREATE *in_sens,
    const TPM2B_PUBLIC *in_pub
) {
    TPM2B_DATA outside_info = { 0, {0} };
    TPML_PCR_SELECTION creation_pcr = { 0, {0} };
    TPMT_SYM_DEF symmetric = { TPM2_ALG_SHA256, 128 };
    ESYS_TR primary_handle = ESYS_TR_NONE;
    ESYS_TR session_handle = ESYS_TR_NONE;

    TSS2_RC rc = Esys_CreatePrimary(
        ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
        in_sens, in_pub, &outside_info, &creation_pcr,
        &primary_handle, NULL, NULL, NULL, NULL
    );
    if (rc != TPM2_RC_SUCCESS) {
        return -1;
    }

    rc = Esys_StartAuthSession(
        ctx, primary_handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, TPM2_SE_POLICY, &symmetric, TPM2_ALG_SHA256, &session_handle
    );
    if (rc != TPM2_RC_SUCCESS) {
        return -2;
    }

    // Vulnerable: Returning without Esys_FlushContext cleanup for primary_handle and session_handle
    return 0;
}

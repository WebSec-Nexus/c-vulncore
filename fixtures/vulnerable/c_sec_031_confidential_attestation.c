// Vulnerable Hardware Attestation & Measurement Integrity - C-SEC-031
// AMD SEV-SNP, Intel TDX, and ARM CCA Remote Attestation & Nonce Replay Defects

#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct snp_attestation_report {
    uint8_t measurement[48];
    uint8_t signature[512];
};

int snp_get_report(const uint8_t *nonce, void *report);

// 1. Vulnerable: Attestation requested with hardcoded static / zero nonce (quote replay attack)
int snp_request_report_static(struct snp_attestation_report *report) {
    uint8_t static_nonce[64] = {0}; // Static zero nonce allows replay of historical quotes
    return snp_get_report(static_nonce, report);
}

// 2. Vulnerable: Return status of snp_get_report() is completely ignored
void snp_request_report_unchecked(const uint8_t *nonce, struct snp_attestation_report *report) {
    // Unchecked return code: failure leaves report uninitialized
    snp_get_report(nonce, report);
}

// 3. Vulnerable: Verification function parses report but ignores measurement and certificate signature
int verify_attestation_quote(const struct snp_attestation_report *report) {
    // Accesses measurement field but never validates against golden baseline or checks cert chain
    if (report->measurement[0] != 0xFF) {
        return 1; // Insecure partial check: missing golden measurement and signature verification
    }
    return 0;
}

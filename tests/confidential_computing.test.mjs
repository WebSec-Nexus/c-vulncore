// Unit & Integration Tests: Hypervisor-Level Confidential Computing & Enclave Isolation (v2.9.0)
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  PageStateAuditor,
  PageStateFindingType,
  AttestationAuditor,
  AttestationFindingType,
  ConfidentialSafetyEngine,
  runConfidentialSafetyAudit,
  EnclaveArchType,
} from '../src/confidential/index.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const vulnerablePageFixture = path.resolve('fixtures/vulnerable/c_sec_030_confidential_page_state.c');
const safePageFixture = path.resolve('fixtures/safe/c_sec_030_confidential_page_state.c');
const vulnerableAttestationFixture = path.resolve('fixtures/vulnerable/c_sec_031_confidential_attestation.c');
const safeAttestationFixture = path.resolve('fixtures/safe/c_sec_031_confidential_attestation.c');

test('PageStateAuditor - detects unvalidated AMD SEV-SNP page in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePageFixture);

  const unvalidatedFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-030' && f.pageViolationType === PageStateFindingType.SEV_SNP_UNVALIDATED_PAGE
  );
  assert.ok(unvalidatedFinding, 'Expected C-SEC-030 finding for unvalidated page state');
  assert.equal(unvalidatedFinding.severity, 'HIGH');
  assert.equal(unvalidatedFinding.cwe, 'CWE-119');
  assert.equal(unvalidatedFinding.enclaveArch, EnclaveArchType.SEV_SNP);
  assert.match(unvalidatedFinding.message, /accessed without preceding 'pvalidate\(\)'/i);
});

test('PageStateAuditor - detects unchecked pvalidate return code in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePageFixture);

  const uncheckedPval = findings.find(
    (f) => f.ruleId === 'C-SEC-030' && f.pageViolationType === PageStateFindingType.SEV_SNP_UNCHECKED_PVALIDATE
  );
  assert.ok(uncheckedPval, 'Expected C-SEC-030 finding for unchecked pvalidate return code');
  assert.equal(uncheckedPval.severity, 'HIGH');
  assert.match(uncheckedPval.message, /return code is discarded without status checking/i);
});

test('PageStateAuditor - detects unchecked Intel TDX page accept in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePageFixture);

  const uncheckedTdx = findings.find(
    (f) => f.ruleId === 'C-SEC-030' && f.pageViolationType === PageStateFindingType.TDX_UNCHECKED_ACCEPT
  );
  assert.ok(uncheckedTdx, 'Expected C-SEC-030 finding for unchecked TDX page accept');
  assert.equal(uncheckedTdx.severity, 'HIGH');
  assert.equal(uncheckedTdx.enclaveArch, EnclaveArchType.INTEL_TDX);
  assert.match(uncheckedTdx.message, /called without return code verification/i);
});

test('PageStateAuditor - detects shared/private memory pointer confusion in hypercall', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePageFixture);

  const aliasingFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-030' && f.pageViolationType === PageStateFindingType.SHARED_PRIVATE_PAGE_CONFUSION
  );
  assert.ok(aliasingFinding, 'Expected C-SEC-030 finding for shared/private memory confusion');
  assert.equal(aliasingFinding.severity, 'HIGH');
  assert.equal(aliasingFinding.cwe, 'CWE-668');
  assert.match(aliasingFinding.message, /passed directly into hypervisor exit/i);
});

test('PageStateAuditor - verifies safe page state fixture has zero C-SEC-030 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safePageFixture);

  const c30Findings = findings.filter((f) => f.ruleId === 'C-SEC-030');
  assert.equal(c30Findings.length, 0, 'Safe fixture should have zero C-SEC-030 findings');
});

test('AttestationAuditor - detects static zero nonce in remote attestation request', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableAttestationFixture);

  const nonceFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-031' && f.attestationViolationType === AttestationFindingType.STATIC_ATTESTATION_NONCE
  );
  assert.ok(nonceFinding, 'Expected C-SEC-031 finding for static attestation nonce');
  assert.equal(nonceFinding.severity, 'HIGH');
  assert.equal(nonceFinding.cwe, 'CWE-294');
  assert.match(nonceFinding.message, /static, zero-initialized, or unrandomized nonce/i);
});

test('AttestationAuditor - detects unchecked attestation return status in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableAttestationFixture);

  const uncheckedStatus = findings.find(
    (f) => f.ruleId === 'C-SEC-031' && f.attestationViolationType === AttestationFindingType.UNCHECKED_ATTESTATION_STATUS
  );
  assert.ok(uncheckedStatus, 'Expected C-SEC-031 finding for unchecked attestation status');
  assert.equal(uncheckedStatus.severity, 'HIGH');
  assert.equal(uncheckedStatus.cwe, 'CWE-325');
  assert.match(uncheckedStatus.message, /Return status of attestation primitive.*is discarded/i);
});

test('AttestationAuditor - detects unverified measurement digest in attestation verification function', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableAttestationFixture);

  const digestFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-031' && f.attestationViolationType === AttestationFindingType.UNVERIFIED_MEASUREMENT_DIGEST
  );
  assert.ok(digestFinding, 'Expected C-SEC-031 finding for unverified measurement digest');
  assert.equal(digestFinding.severity, 'HIGH');
  assert.match(digestFinding.message, /omits comparison against expected golden measurement/i);
});

test('AttestationAuditor - detects missing certificate chain & signature validation', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableAttestationFixture);

  const certFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-031' && f.attestationViolationType === AttestationFindingType.MISSING_CERT_CHAIN_VERIFICATION
  );
  assert.ok(certFinding, 'Expected C-SEC-031 finding for missing certificate chain validation');
  assert.equal(certFinding.severity, 'HIGH');
  assert.match(certFinding.message, /does not verify the hardware certificate chain/i);
});

test('AttestationAuditor - verifies safe attestation fixture has zero C-SEC-031 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeAttestationFixture);

  const c31Findings = findings.filter((f) => f.ruleId === 'C-SEC-031');
  assert.equal(c31Findings.length, 0, 'Safe fixture should have zero C-SEC-031 findings');
});

test('ConfidentialSafetyEngine - architecture detection and remediation synthesizers', () => {
  const engine = new ConfidentialSafetyEngine();

  assert.equal(engine.detectEnclaveArch('void snp_guest_init() { pvalidate(v, 0, 1); }'), EnclaveArchType.SEV_SNP);
  assert.equal(engine.detectEnclaveArch('void tdx_accept() { tdcall(TDG_MEM_PAGE_ACCEPT); }'), EnclaveArchType.INTEL_TDX);
  assert.equal(engine.detectEnclaveArch('void cca_realm() { rsi_ipa_state_set(); }'), EnclaveArchType.ARM_CCA);

  // Test synthesizers
  const pvalCode = engine.synthesizePvalidateGuard('page_vaddr', 'page_pfn');
  assert.match(pvalCode, /pvalidate\(\(unsigned long\)\(page_vaddr\), RMP_PG_SIZE_4K, 1\)/);
  assert.match(pvalCode, /sev_snp_terminate/);

  const tdxCode = engine.synthesizeTdxPageAccept('gpa_target', 'page_count');
  assert.match(tdxCode, /tdg_mem_page_accept/);
  assert.match(tdxCode, /tdx_panic_halt/);

  const nonceCode = engine.synthesizeAttestationNonceValidator('req.user_data');
  assert.match(nonceCode, /getrandom\(fresh_nonce, sizeof\(fresh_nonce\), 0\)/);
  assert.match(nonceCode, /memcpy\(req\.user_data, fresh_nonce, sizeof\(fresh_nonce\)\)/);

  const bounceCode = engine.synthesizeSharedBounceBuffer('private_data', 'data_len');
  assert.match(bounceCode, /swiotlb_alloc_shared_buffer\(data_len\)/);
  assert.match(bounceCode, /memcpy\(shared_bounce, private_data, data_len\)/);

  const measCode = engine.synthesizeMeasurementVerification('quote', 'golden_hash');
  assert.match(measCode, /CRYPTO_memcmp\(quote->measurement, golden_hash, sizeof\(golden_hash\)\)/);
});

test('LSP Hover - provides enriched guidance and badges for C-SEC-030 and C-SEC-031', () => {
  const hover30 = formatHoverMarkdown({
    ruleId: 'C-SEC-030',
    title: 'Confidential VM Unvalidated Page State',
    severity: 'HIGH',
    cwe: 'CWE-119',
    owasp: 'A04:2026 - Insecure Design',
    pageViolationType: PageStateFindingType.SEV_SNP_UNVALIDATED_PAGE,
    enclaveArch: EnclaveArchType.SEV_SNP,
    cvss: { score: 8.8, vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H' },
    message: 'Page accessed without pvalidate()',
  });

  assert.match(hover30, /Confidential Computing.*SEV_SNP/);
  assert.match(hover30, /SEV_SNP_UNVALIDATED_PAGE/);
  assert.match(hover30, /pvalidate\(\)/);

  const hover31 = formatHoverMarkdown({
    ruleId: 'C-SEC-031',
    title: 'Attestation Nonce Replay Vulnerability',
    severity: 'HIGH',
    cwe: 'CWE-294',
    owasp: 'A02:2026 - Cryptographic Failures',
    attestationViolationType: AttestationFindingType.STATIC_ATTESTATION_NONCE,
    enclaveArch: EnclaveArchType.SEV_SNP,
    cvss: { score: 7.9, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N' },
    message: 'Static zero nonce used',
  });

  assert.match(hover31, /Remote Attestation.*SEV_SNP/);
  assert.match(hover31, /STATIC_ATTESTATION_NONCE/);
  assert.match(hover31, /getrandom\(\)/);
});

test('LSP CodeActions - synthesizes QuickFix for C-SEC-030 and C-SEC-031', () => {
  const docUri = 'file:///test/confidential.c';
  const docText = '    pvalidate(vaddr, 0, 1);\n    snp_get_report(nonce, report);\n';

  const diag30 = {
    code: 'C-SEC-030',
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 27 } },
    message: 'pvalidate return code ignored',
  };
  const actions30 = generateCodeActions(docUri, docText, null, { diagnostics: [diag30] });
  assert.ok(actions30.length > 0, 'Expected QuickFix action for C-SEC-030');
  assert.match(actions30[0].title, /Verify page validation \/ acceptance return code/i);

  const diag31 = {
    code: 'C-SEC-031',
    range: { start: { line: 1, character: 4 }, end: { line: 1, character: 34 } },
    message: 'static nonce used in attestation',
  };
  const actions31 = generateCodeActions(docUri, docText, null, { diagnostics: [diag31] });
  assert.ok(actions31.length > 0, 'Expected QuickFix action for C-SEC-031');
  assert.match(actions31[0].title, /Generate fresh 64-byte random nonce/i);
});

test('Audit - CLI & API populates confidential summary metrics', async () => {
  const result = await audit(vulnerablePageFixture, {
    confidential: true,
    enclaveType: 'sev-snp',
  });

  assert.ok(result.summary.confidential, 'Expected summary.confidential object');
  assert.ok(result.summary.confidential.totalConfidentialViolations > 0);
  assert.ok(result.summary.confidential.pageStateViolations > 0);
  assert.equal(result.summary.confidential.enclaveArch, 'sev-snp');

  // CLI execution verification
  const stdout = execFileSync(
    process.execPath,
    ['bin/c-vulncore.mjs', vulnerablePageFixture, '--confidential', '--format', 'json'],
    { encoding: 'utf8' }
  );
  const parsed = JSON.parse(stdout);
  assert.ok(parsed.summary.confidential);
  assert.ok(parsed.findings.some((f) => f.ruleId === 'C-SEC-030'));
});

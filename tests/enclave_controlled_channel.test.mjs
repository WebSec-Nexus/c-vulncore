// Unit & Integration Tests: Enclave Transient Execution & Controlled-Channel Side-Channel Auditor (v3.1.0)
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  AepControlledChannelAuditor,
  EnclaveAepFindingType,
  EnclaveModelType,
  TrustzoneTransitionAuditor,
  TrustzoneFindingType,
  EnclaveSafetyEngine,
  runEnclaveSafetyAudit,
} from '../src/enclave/index.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const vulnerableAepFixture = path.resolve('fixtures/vulnerable/c_sec_034_enclave_aep.c');
const safeAepFixture = path.resolve('fixtures/safe/c_sec_034_enclave_aep.c');
const vulnerableTrustzoneFixture = path.resolve('fixtures/vulnerable/c_sec_035_trustzone_transition.c');
const safeTrustzoneFixture = path.resolve('fixtures/safe/c_sec_035_trustzone_transition.c');

test('AepControlledChannelAuditor - detects secret-dependent branching inside enclave', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableAepFixture);

  const branchFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-034' && f.aepLeakageType === EnclaveAepFindingType.ENCLAVE_SECRET_DEPENDENT_BRANCH
  );
  assert.ok(branchFinding, 'Expected C-SEC-034 finding for secret-dependent branch');
  assert.equal(branchFinding.severity, 'HIGH');
  assert.equal(branchFinding.cwe, 'CWE-200');
  assert.match(branchFinding.message, /Branch divergence causes observable 4KB page access transitions/i);
});

test('AepControlledChannelAuditor - detects secret-indexed table access in enclave', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableAepFixture);

  const tableFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-034' && f.aepLeakageType === EnclaveAepFindingType.ENCLAVE_SECRET_INDEXED_TABLE
  );
  assert.ok(tableFinding, 'Expected C-SEC-034 finding for secret-indexed table access');
  assert.equal(tableFinding.severity, 'HIGH');
  assert.equal(tableFinding.cwe, 'CWE-385');
  assert.match(tableFinding.message, /multi-page tables leak secret index bits/i);
});

test('AepControlledChannelAuditor - detects unmasked AEP handler registration', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableAepFixture);

  const aepHandlerFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-034' && f.aepLeakageType === EnclaveAepFindingType.ENCLAVE_UNMASKED_AEP_HANDLER
  );
  assert.ok(aepHandlerFinding, 'Expected C-SEC-034 finding for unmasked AEP handler');
  assert.equal(aepHandlerFinding.severity, 'HIGH');
  assert.match(aepHandlerFinding.message, /without fault address scrubbing/i);
});

test('AepControlledChannelAuditor - verifies safe enclave fixture has zero C-SEC-034 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeAepFixture);

  const c34Findings = findings.filter((f) => f.ruleId === 'C-SEC-034');
  assert.equal(c34Findings.length, 0, 'Safe fixture should have zero C-SEC-034 findings');
});

test('TrustzoneTransitionAuditor - detects unvalidated SMC Normal World pointer', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableTrustzoneFixture);

  const pointerFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-035' && f.trustzoneViolationType === TrustzoneFindingType.TRUSTZONE_UNVALIDATED_SMC_POINTER
  );
  assert.ok(pointerFinding, 'Expected C-SEC-035 finding for unvalidated SMC pointer');
  assert.equal(pointerFinding.severity, 'HIGH');
  assert.equal(pointerFinding.cwe, 'CWE-862');
  assert.match(pointerFinding.message, /without validating that it resides strictly in Non-Secure RAM/i);
});

test('TrustzoneTransitionAuditor - detects unscrubbed register remnants on SMC return', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableTrustzoneFixture);

  const scrubFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-035' && f.trustzoneViolationType === TrustzoneFindingType.TRUSTZONE_UNSCRUBBED_REGISTER_LEAK
  );
  assert.ok(scrubFinding, 'Expected C-SEC-035 finding for unscrubbed registers on SMC return');
  assert.equal(scrubFinding.severity, 'HIGH');
  assert.equal(scrubFinding.cwe, 'CWE-200');
  assert.match(scrubFinding.message, /without zeroizing general-purpose or vector registers/i);
});

test('TrustzoneTransitionAuditor - detects world state desynchronization without lock', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableTrustzoneFixture);

  const lockFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-035' && f.trustzoneViolationType === TrustzoneFindingType.TRUSTZONE_WORLD_STATE_DESYNC
  );
  assert.ok(lockFinding, 'Expected C-SEC-035 finding for world state desynchronization');
  assert.equal(lockFinding.severity, 'HIGH');
  assert.equal(lockFinding.cwe, 'CWE-667');
  assert.match(lockFinding.message, /without acquiring a world state transition lock/i);
});

test('TrustzoneTransitionAuditor - verifies safe TrustZone fixture has zero C-SEC-035 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeTrustzoneFixture);

  const c35Findings = findings.filter((f) => f.ruleId === 'C-SEC-035');
  assert.equal(c35Findings.length, 0, 'Safe fixture should have zero C-SEC-035 findings');
});

test('EnclaveSafetyEngine - coordinates audit, detects models, and synthesizes remediation helpers', () => {
  const engine = new EnclaveSafetyEngine();
  const obliviousHelper = engine.synthesizeObliviousLookup();
  const registerScrubber = engine.synthesizeRegisterScrubber();
  const nsValidator = engine.synthesizeNsBufferValidator();

  assert.match(obliviousHelper, /enclave_oblivious_lookup_32/);
  assert.match(registerScrubber, /trustzone_scrub_and_return/);
  assert.match(nsValidator, /trustzone_validate_ns_buffer/);

  const modelSgx = engine.detectEnclaveModel('void sgx_enclave_call(void) {}', null, 'enclave.c');
  assert.equal(modelSgx, EnclaveModelType.INTEL_SGX);

  const modelTz = engine.detectEnclaveModel('void optee_smc_handler(void) {}', null, 'tz_service.c');
  assert.equal(modelTz, EnclaveModelType.ARM_TRUSTZONE);
});

test('Audit - CLI & API populates enclave summary metrics', async () => {
  const result = await audit(vulnerableAepFixture, { enclave: true });
  assert.ok(result.summary.enclave, 'Expected enclave summary object');
  assert.ok(result.summary.enclave.totalEnclaveViolations > 0);
  assert.ok(result.summary.enclave.aepLeakageViolations > 0);
  assert.ok(Array.isArray(result.enclaveResults));
});

test('LSP Hover - provides remediation guidance and badges for C-SEC-034 and C-SEC-035', () => {
  const finding34 = {
    ruleId: 'C-SEC-034',
    title: 'Enclave Asynchronous Page Fault Controlled-Channel Leakage',
    severity: 'HIGH',
    aepLeakageType: EnclaveAepFindingType.ENCLAVE_SECRET_DEPENDENT_BRANCH,
    enclaveModel: 'INTEL_SGX',
    line: 12,
    cwe: 'CWE-200',
    owasp: 'A02:2026',
    message: 'Secret-dependent conditional branch in enclave',
  };

  const md34 = formatHoverMarkdown(finding34);
  assert.match(md34, /AEP Side-Channel/);
  assert.match(md34, /ENCLAVE_SECRET_DEPENDENT_BRANCH/);
  assert.match(md34, /enclave_oblivious_lookup_32/);

  const finding35 = {
    ruleId: 'C-SEC-035',
    title: 'TrustZone World Transition State Desynchronization & Register Leakage',
    severity: 'HIGH',
    trustzoneViolationType: TrustzoneFindingType.TRUSTZONE_UNSCRUBBED_REGISTER_LEAK,
    enclaveModel: 'ARM_TRUSTZONE',
    line: 25,
    cwe: 'CWE-200',
    owasp: 'A02:2026',
    message: 'World switch return without zeroizing registers',
  };

  const md35 = formatHoverMarkdown(finding35);
  assert.match(md35, /TrustZone World Switch/);
  assert.match(md35, /TRUSTZONE_UNSCRUBBED_REGISTER_LEAK/);
  assert.match(md35, /trustzone_scrub_and_return/);
});

test('LSP Code Actions - generates QuickFix suggestions for C-SEC-034 and C-SEC-035', () => {
  const diag34 = {
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
    code: 'C-SEC-034',
    message: 'Secret table lookup',
  };

  const actions34 = generateCodeActions('file:///test.c', '    uint32_t val = sbox[key];\n', null, {
    diagnostics: [diag34],
  });
  assert.ok(actions34.length > 0);
  assert.match(actions34[0].title, /oblivious lookup/i);

  const diag35 = {
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
    code: 'C-SEC-035',
    message: 'Unscrubbed registers on SMC return',
  };

  const actions35 = generateCodeActions('file:///test.c', '    return 0;\n', null, {
    diagnostics: [diag35],
  });
  assert.ok(actions35.length > 0);
  assert.match(actions35[0].title, /Zeroize general-purpose registers/i);
});

test('CLI - runs scan with --enclave flag', () => {
  const output = execFileSync(
    process.execPath,
    ['bin/c-vulncore.mjs', vulnerableAepFixture, '--enclave', '--format', 'json'],
    { encoding: 'utf-8' }
  );
  const parsed = JSON.parse(output);
  assert.ok(parsed.summary.enclave, 'CLI JSON output should contain enclave summary');
  assert.ok(parsed.summary.enclave.totalEnclaveViolations > 0);
});

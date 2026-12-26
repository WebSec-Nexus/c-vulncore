// Test Suite: Enclave Page Fault Invariant & Microarchitectural Memory Cloaking Verifier (M24)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  MemoryCloakingFindingType,
  MemoryCloakingAuditor,
  GpaAliasingFindingType,
  GpaAliasingAuditor,
  ConfidentialSafetyEngine,
  runConfidentialSafetyAudit,
} from '../src/confidential/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_CLOAKING_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_050_memory_cloaking.c');
const SAFE_CLOAKING_FIXTURE = path.resolve('fixtures/safe/c_sec_050_memory_cloaking.c');
const VULN_GPA_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_051_gpa_aliasing.c');
const SAFE_GPA_FIXTURE = path.resolve('fixtures/safe/c_sec_051_gpa_aliasing.c');

test('MemoryCloakingAuditor - detects unvalidated page fault handler in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_CLOAKING_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new MemoryCloakingAuditor();
  const result = auditor.auditMemoryCloakingAst(ast, VULN_CLOAKING_FIXTURE, { source: code, lines: code.split('\n') });

  const pfFinding = result.findings.find(
    (f) => f.findingType === MemoryCloakingFindingType.ENCLAVE_PAGE_FAULT_INVARIANT_VIOLATION
  );
  assert.ok(pfFinding, 'Expected ENCLAVE_PAGE_FAULT_INVARIANT_VIOLATION finding');
  assert.strictEqual(pfFinding.ruleId, 'C-SEC-050');
  assert.strictEqual(pfFinding.severity, 'HIGH');
  assert.match(pfFinding.message, /Confidential page fault handler 'vc_handle_page_fault'/);
});

test('MemoryCloakingAuditor - detects unscrubbed register leak in exception exit in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_CLOAKING_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new MemoryCloakingAuditor();
  const result = auditor.auditMemoryCloakingAst(ast, VULN_CLOAKING_FIXTURE, { source: code, lines: code.split('\n') });

  const leakFinding = result.findings.find(
    (f) => f.findingType === MemoryCloakingFindingType.UNENCRYPTED_PAGE_FAULT_REGISTER_LEAK
  );
  assert.ok(leakFinding, 'Expected UNENCRYPTED_PAGE_FAULT_REGISTER_LEAK finding');
  assert.strictEqual(leakFinding.ruleId, 'C-SEC-050');
  assert.strictEqual(leakFinding.severity, 'MEDIUM');
  assert.match(leakFinding.message, /scrubbing sensitive architectural registers/);
});

test('MemoryCloakingAuditor - detects dynamic page conversion state transition failure in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_CLOAKING_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new MemoryCloakingAuditor();
  const result = auditor.auditMemoryCloakingAst(ast, VULN_CLOAKING_FIXTURE, { source: code, lines: code.split('\n') });

  const transFindings = result.findings.filter(
    (f) => f.findingType === MemoryCloakingFindingType.UNVALIDATED_PAGE_STATE_TRANSITION
  );
  assert.ok(transFindings.length >= 1, 'Expected at least 1 UNVALIDATED_PAGE_STATE_TRANSITION finding');
  assert.strictEqual(transFindings[0].ruleId, 'C-SEC-050');
  assert.strictEqual(transFindings[0].severity, 'HIGH');
});

test('MemoryCloakingAuditor - detects hypervisor memory cloaking remap without RMP verification', () => {
  const code = fs.readFileSync(VULN_CLOAKING_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new MemoryCloakingAuditor();
  const result = auditor.auditMemoryCloakingAst(ast, VULN_CLOAKING_FIXTURE, { source: code, lines: code.split('\n') });

  const remapFinding = result.findings.find(
    (f) => f.findingType === MemoryCloakingFindingType.HYPERVISOR_MEMORY_CLOAKING_REMAP
  );
  assert.ok(remapFinding, 'Expected HYPERVISOR_MEMORY_CLOAKING_REMAP finding');
  assert.strictEqual(remapFinding.ruleId, 'C-SEC-050');
  assert.strictEqual(remapFinding.severity, 'HIGH');
});

test('MemoryCloakingAuditor - verifies safe memory cloaking fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_CLOAKING_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new MemoryCloakingAuditor();
  const result = auditor.auditMemoryCloakingAst(ast, SAFE_CLOAKING_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Expected zero findings in safe cloaking fixture');
  assert.strictEqual(result.summary.totalMemoryCloakingViolations, 0);
});

test('GpaAliasingAuditor - detects insecure hardcoded GPA shared-bit masking in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_GPA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new GpaAliasingAuditor();
  const result = auditor.auditGpaAliasingAst(ast, VULN_GPA_FIXTURE, { source: code, lines: code.split('\n') });

  const maskFinding = result.findings.find(
    (f) => f.findingType === GpaAliasingFindingType.GPA_SHARED_BIT_MASKING_DEFECT
  );
  assert.ok(maskFinding, 'Expected GPA_SHARED_BIT_MASKING_DEFECT finding');
  assert.strictEqual(maskFinding.ruleId, 'C-SEC-051');
  assert.strictEqual(maskFinding.severity, 'HIGH');
  assert.match(maskFinding.message, /hardcoded bit position without querying host CPU physical address bits/);
});

test('GpaAliasingAuditor - detects unhandled page size mismatch in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_GPA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new GpaAliasingAuditor();
  const result = auditor.auditGpaAliasingAst(ast, VULN_GPA_FIXTURE, { source: code, lines: code.split('\n') });

  const sizeFinding = result.findings.find(
    (f) => f.findingType === GpaAliasingFindingType.PAGE_SIZE_ALIASING_DESYNC
  );
  assert.ok(sizeFinding, 'Expected PAGE_SIZE_ALIASING_DESYNC finding');
  assert.strictEqual(sizeFinding.ruleId, 'C-SEC-051');
  assert.strictEqual(sizeFinding.severity, 'HIGH');
  assert.match(sizeFinding.message, /omits handling for page size mismatch/);
});

test('GpaAliasingAuditor - detects double acceptance desynchronization in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_GPA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new GpaAliasingAuditor();
  const result = auditor.auditGpaAliasingAst(ast, VULN_GPA_FIXTURE, { source: code, lines: code.split('\n') });

  const doubleFinding = result.findings.find(
    (f) => f.findingType === GpaAliasingFindingType.DOUBLE_ACCEPTANCE_DESYNC
  );
  assert.ok(doubleFinding, 'Expected DOUBLE_ACCEPTANCE_DESYNC finding');
  assert.strictEqual(doubleFinding.ruleId, 'C-SEC-051');
  assert.strictEqual(doubleFinding.severity, 'MEDIUM');
});

test('GpaAliasingAuditor - detects multi-mapping GPA aliasing hazard in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_GPA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new GpaAliasingAuditor();
  const result = auditor.auditGpaAliasingAst(ast, VULN_GPA_FIXTURE, { source: code, lines: code.split('\n') });

  const multiFinding = result.findings.find(
    (f) => f.findingType === GpaAliasingFindingType.GPA_MULTI_MAPPING_ALIAS
  );
  assert.ok(multiFinding, 'Expected GPA_MULTI_MAPPING_ALIAS finding');
  assert.strictEqual(multiFinding.ruleId, 'C-SEC-051');
  assert.strictEqual(multiFinding.severity, 'HIGH');
});

test('GpaAliasingAuditor - verifies safe GPA aliasing fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_GPA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new GpaAliasingAuditor();
  const result = auditor.auditGpaAliasingAst(ast, SAFE_GPA_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Expected zero findings in safe GPA fixture');
  assert.strictEqual(result.summary.totalGpaAliasingViolations, 0);
});

test('ConfidentialSafetyEngine - coordinates audit and synthesizes remediation helpers', () => {
  const engine = new ConfidentialSafetyEngine();
  const pfGuard = engine.synthesizeEnclavePageFaultGuard('fault_addr');
  assert.match(pfGuard, /is_valid_private_gpa\(fault_addr\)/);
  assert.match(pfGuard, /rmp_check_validated\(fault_addr\)/);
  assert.match(pfGuard, /memzero_explicit/);

  const sharedMask = engine.synthesizeGpaSharedBitMask('gpa');
  assert.match(sharedMask, /boot_cpu_data\.x86_phys_bits/);
  assert.match(sharedMask, /tdx_shared_mask/);
});

test('Audit - CLI & API populates confidential summary metrics and findings for C-SEC-050 and C-SEC-051', async () => {
  const res = await audit(VULN_CLOAKING_FIXTURE, { confidential: true });
  assert.ok(res.allFindings.length > 0);
  assert.ok(res.summary.confidential);
  assert.ok(res.summary.confidential.memoryCloakingViolations > 0);

  const resGpa = await audit(VULN_GPA_FIXTURE, { confidential: true });
  assert.ok(resGpa.allFindings.length > 0);
  assert.ok(resGpa.summary.confidential);
  assert.ok(resGpa.summary.confidential.gpaAliasingViolations > 0);
});

test('LSP Hover - provides remediation guidance for C-SEC-050 and C-SEC-051', () => {
  const finding50 = {
    ruleId: 'C-SEC-050',
    title: 'Confidential Enclave Memory Cloaking Hazard & Page Fault Invariant Violation',
    file: 'test.c',
    line: 12,
    cwe: 'CWE-119',
    severity: 'HIGH',
    message: 'Page fault invariant failure',
  };
  const hover50 = formatHoverMarkdown(finding50);
  assert.match(hover50, /C-SEC-050/);
  assert.match(hover50, /is_valid_private_gpa/);

  const finding51 = {
    ruleId: 'C-SEC-051',
    title: 'Hypervisor GPA Aliasing Defect & Confidential Page Size Desync',
    file: 'test.c',
    line: 25,
    cwe: 'CWE-682',
    severity: 'HIGH',
    message: 'GPA aliasing defect',
  };
  const hover51 = formatHoverMarkdown(finding51);
  assert.match(hover51, /C-SEC-051/);
  assert.match(hover51, /boot_cpu_data\.x86_phys_bits/);
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-050 and C-SEC-051', () => {
  const docUri = 'file:///workspace/test.c';
  const diag50 = {
    code: 'C-SEC-050',
    message: 'Confidential page fault handler handles faulting GPA without verifying bounds',
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 30 } },
  };
  const actions50 = generateCodeActions(docUri, 'void vc_handle_page_fault() {', null, {
    diagnostics: [diag50],
  });
  assert.ok(actions50.length > 0);
  assert.match(actions50[0].title, /C-SEC-050|private GPA bounds check/);
  assert.match(actions50[0].edit.changes[docUri][0].newText, /is_valid_private_gpa/);

  const diag51 = {
    code: 'C-SEC-051',
    message: 'Insecure hardcoded GPA shared-bit masking',
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 40 } },
  };
  const actions51 = generateCodeActions(docUri, 'uint64_t shared = gpa | (1ULL << 51);', null, {
    diagnostics: [diag51],
  });
  assert.ok(actions51.length > 0);
  assert.match(actions51[0].title, /C-SEC-051|dynamic CPU physical bits/);
  assert.match(actions51[0].edit.changes[docUri][0].newText, /boot_cpu_data\.x86_phys_bits/);
});

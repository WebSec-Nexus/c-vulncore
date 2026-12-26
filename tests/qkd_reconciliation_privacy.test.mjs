// Test Suite: QKD Bit-Level Error Correction & Privacy Amplification Verifier (M23)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  QkdReconciliationFindingType,
  QkdReconciliationAuditor,
  PrivacyAmplificationFindingType,
  PrivacyAmplificationAuditor,
  QkdSafetyEngine,
  runQkdSafetyAudit,
} from '../src/qkd/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_RECON_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_048_qkd_reconciliation.c');
const SAFE_RECON_FIXTURE = path.resolve('fixtures/safe/c_sec_048_qkd_reconciliation.c');
const VULN_PA_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_049_privacy_amplification.c');
const SAFE_PA_FIXTURE = path.resolve('fixtures/safe/c_sec_049_privacy_amplification.c');

test('QkdReconciliationAuditor - detects untracked parity disclosure over classical channel', () => {
  const code = fs.readFileSync(VULN_RECON_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdReconciliationAuditor();
  const result = auditor.auditReconciliationAst(ast, VULN_RECON_FIXTURE, { source: code, lines: code.split('\n') });

  const leakFinding = result.findings.find(
    (f) => f.findingType === QkdReconciliationFindingType.QKD_RECONCILIATION_UNTRACKED_LEAKAGE
  );
  assert.ok(leakFinding, 'Expected QKD_RECONCILIATION_UNTRACKED_LEAKAGE finding');
  assert.strictEqual(leakFinding.ruleId, 'C-SEC-048');
  assert.strictEqual(leakFinding.severity, 'HIGH');
  assert.match(leakFinding.message, /without tracking cumulative leaked bits \(Leak_IR\)/);
});

test('QkdReconciliationAuditor - detects non-constant-time syndrome comparison timing leak', () => {
  const code = fs.readFileSync(VULN_RECON_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdReconciliationAuditor();
  const result = auditor.auditReconciliationAst(ast, VULN_RECON_FIXTURE, { source: code, lines: code.split('\n') });

  const timingFinding = result.findings.find(
    (f) => f.findingType === QkdReconciliationFindingType.QKD_RECONCILIATION_NON_CONSTANT_TIME_SYNDROME
  );
  assert.ok(timingFinding, 'Expected QKD_RECONCILIATION_NON_CONSTANT_TIME_SYNDROME finding');
  assert.strictEqual(timingFinding.ruleId, 'C-SEC-048');
  assert.strictEqual(timingFinding.severity, 'MEDIUM');
});

test('QkdReconciliationAuditor - detects unbounded error correction while-loop', () => {
  const code = fs.readFileSync(VULN_RECON_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdReconciliationAuditor();
  const result = auditor.auditReconciliationAst(ast, VULN_RECON_FIXTURE, { source: code, lines: code.split('\n') });

  const loopFinding = result.findings.find(
    (f) => f.findingType === QkdReconciliationFindingType.QKD_RECONCILIATION_UNBOUNDED_CASCADE_LOOP
  );
  assert.ok(loopFinding, 'Expected QKD_RECONCILIATION_UNBOUNDED_CASCADE_LOOP finding');
  assert.strictEqual(loopFinding.ruleId, 'C-SEC-048');
  assert.strictEqual(loopFinding.severity, 'HIGH');
});

test('QkdReconciliationAuditor - detects unchecked dynamic block size calculation', () => {
  const code = fs.readFileSync(VULN_RECON_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdReconciliationAuditor();
  const result = auditor.auditReconciliationAst(ast, VULN_RECON_FIXTURE, { source: code, lines: code.split('\n') });

  const overflowFinding = result.findings.find(
    (f) => f.findingType === QkdReconciliationFindingType.QKD_RECONCILIATION_SYNDROME_OVERFLOW
  );
  assert.ok(overflowFinding, 'Expected QKD_RECONCILIATION_SYNDROME_OVERFLOW finding');
  assert.strictEqual(overflowFinding.ruleId, 'C-SEC-048');
  assert.strictEqual(overflowFinding.severity, 'HIGH');
});

test('QkdReconciliationAuditor - verifies safe reconciliation fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_RECON_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdReconciliationAuditor();
  const result = auditor.auditReconciliationAst(ast, SAFE_RECON_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe reconciliation fixture must have 0 findings');
  assert.strictEqual(result.summary.totalViolations, 0);
});

test('PrivacyAmplificationAuditor - detects weak PRNG used for Toeplitz hash seed', () => {
  const code = fs.readFileSync(VULN_PA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PrivacyAmplificationAuditor();
  const result = auditor.auditPrivacyAmplificationAst(ast, VULN_PA_FIXTURE, { source: code, lines: code.split('\n') });

  const seedFinding = result.findings.find(
    (f) => f.findingType === PrivacyAmplificationFindingType.QKD_TOEPLITZ_INSECURE_SEED_ENTROPY
  );
  assert.ok(seedFinding, 'Expected QKD_TOEPLITZ_INSECURE_SEED_ENTROPY finding');
  assert.strictEqual(seedFinding.ruleId, 'C-SEC-049');
  assert.strictEqual(seedFinding.severity, 'CRITICAL');
});

test('PrivacyAmplificationAuditor - detects compression bound omission (Leak_IR not deducted)', () => {
  const code = fs.readFileSync(VULN_PA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PrivacyAmplificationAuditor();
  const result = auditor.auditPrivacyAmplificationAst(ast, VULN_PA_FIXTURE, { source: code, lines: code.split('\n') });

  const compFinding = result.findings.find(
    (f) => f.findingType === PrivacyAmplificationFindingType.QKD_PRIVACY_AMPLIFICATION_COMPRESSION_DEFECT
  );
  assert.ok(compFinding, 'Expected QKD_PRIVACY_AMPLIFICATION_COMPRESSION_DEFECT finding');
  assert.strictEqual(compFinding.ruleId, 'C-SEC-049');
  assert.strictEqual(compFinding.severity, 'HIGH');
});

test('PrivacyAmplificationAuditor - detects raw sifted key buffer unwiped after privacy amplification', () => {
  const code = fs.readFileSync(VULN_PA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PrivacyAmplificationAuditor();
  const result = auditor.auditPrivacyAmplificationAst(ast, VULN_PA_FIXTURE, { source: code, lines: code.split('\n') });

  const wipeFinding = result.findings.find(
    (f) => f.findingType === PrivacyAmplificationFindingType.QKD_TOEPLITZ_KEY_BUFFER_UNWIPED
  );
  assert.ok(wipeFinding, 'Expected QKD_TOEPLITZ_KEY_BUFFER_UNWIPED finding');
  assert.strictEqual(wipeFinding.ruleId, 'C-SEC-049');
  assert.strictEqual(wipeFinding.severity, 'HIGH');
});

test('PrivacyAmplificationAuditor - verifies safe privacy amplification fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_PA_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PrivacyAmplificationAuditor();
  const result = auditor.auditPrivacyAmplificationAst(ast, SAFE_PA_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe privacy amplification fixture must have 0 findings');
  assert.strictEqual(result.summary.totalViolations, 0);
});

test('QkdSafetyEngine - coordinates reconciliation and privacy amplification with synthesizers', () => {
  const engine = new QkdSafetyEngine();
  const reconGuard = engine.synthesizeCascadeReconciliationGuard();
  assert.match(reconGuard, /leak_ir_bits/);
  assert.match(reconGuard, /qkd_constant_time_syndrome_cmp/);

  const paGuard = engine.synthesizeToeplitzPrivacyAmplification();
  assert.match(paGuard, /Leftover Hash Lemma/);
  assert.match(paGuard, /qkd_privacy_amplification/);
  assert.match(paGuard, /volatile uint8_t \*p/);
});

test('Audit - CLI & API populates QKD reconciliation & privacy amplification metrics', async () => {
  const result = await audit(VULN_RECON_FIXTURE, {
    qkd: true,
  });

  assert.ok(result.summary.qkd, 'Expected summary.qkd to be defined');
  assert.ok(result.summary.qkd.totalQkdPhotonicViolations > 0);
  assert.ok(result.summary.qkd.reconciliationLeakViolations > 0);
});

test('LSP Hover - provides remediation guidance for C-SEC-048 and C-SEC-049', () => {
  const hover48 = formatHoverMarkdown({
    ruleId: 'C-SEC-048',
    title: 'QKD Information Reconciliation Leakage & Syndrome Defect',
    cwe: 'CWE-200',
    severity: 'HIGH',
    cvss: { score: 8.8, severity: 'HIGH' },
    message: 'Untracked parity disclosure over public classical channel',
  });
  assert.match(hover48, /C-SEC-048/);
  assert.match(hover48, /leak_ir_bits/);

  const hover49 = formatHoverMarkdown({
    ruleId: 'C-SEC-049',
    title: 'Privacy Amplification Toeplitz Matrix Defect & Unpurged Entropy',
    cwe: 'CWE-338',
    severity: 'CRITICAL',
    cvss: { score: 9.1, severity: 'CRITICAL' },
    message: 'Toeplitz hash seed generated via weak PRNG',
  });
  assert.match(hover49, /C-SEC-049/);
  assert.match(hover49, /Leftover Hash Lemma/);
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-048 and C-SEC-049', () => {
  const docUri = 'file:///workspace/qkd_reconciliation.c';
  const docText = 'exchange_parity(local_parity);';
  const actions48 = generateCodeActions(docUri, docText, null, {
    diagnostics: [
      {
        code: 'C-SEC-048',
        message: 'Untracked parity disclosure',
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 30 } },
      },
    ],
  });
  assert.ok(actions48.length > 0);
  assert.match(actions48[0].title, /Track disclosed parity bits in Leak_IR/);

  const actions49 = generateCodeActions(docUri, 'toeplitz_seed[i] = rand();', null, {
    diagnostics: [
      {
        code: 'C-SEC-049',
        message: 'Toeplitz seed generated via weak PRNG',
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 26 } },
      },
    ],
  });
  assert.ok(actions49.length > 0);
  assert.match(actions49[0].title, /Deduct reconciliation leakage/);
});

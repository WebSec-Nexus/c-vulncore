// Test Suite: Quantum Key Distribution (QKD) & Photonic Entropy Source Auditor (M17)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  QkdFindingType,
  QkdProtocolType,
  QkdProtocolAuditor,
  PhotonicFindingType,
  PhotonicEntropyAuditor,
  QkdSafetyEngine,
  runQkdSafetyAudit,
} from '../src/qkd/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_QKD_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_036_qkd_sifting.c');
const SAFE_QKD_FIXTURE = path.resolve('fixtures/safe/c_sec_036_qkd_sifting.c');
const VULN_PHOTONIC_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_037_photonic_entropy.c');
const SAFE_PHOTONIC_FIXTURE = path.resolve('fixtures/safe/c_sec_037_photonic_entropy.c');

test('QkdProtocolAuditor - detects unasserted QBER abort in vulnerable BB84 reconciliation', () => {
  const code = fs.readFileSync(VULN_QKD_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdProtocolAuditor();
  const result = auditor.auditQkdProtocolAst(ast, VULN_QKD_FIXTURE, { source: code, lines: code.split('\n') });

  const qberFinding = result.findings.find(
    (f) => f.findingType === QkdFindingType.QKD_UNABORTED_EXCESSIVE_QBER
  );
  assert.ok(qberFinding, 'Expected QKD_UNABORTED_EXCESSIVE_QBER finding');
  assert.strictEqual(qberFinding.ruleId, 'C-SEC-036');
  assert.strictEqual(qberFinding.severity, 'HIGH');
  assert.match(qberFinding.message, /Quantum Bit Error Rate variable 'qber' is computed without a strict/);
});

test('QkdProtocolAuditor - detects unpurged disclosed test bits leak', () => {
  const code = fs.readFileSync(VULN_QKD_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdProtocolAuditor();
  const result = auditor.auditQkdProtocolAst(ast, VULN_QKD_FIXTURE, { source: code, lines: code.split('\n') });

  const testBitsFinding = result.findings.find(
    (f) => f.findingType === QkdFindingType.QKD_UNPURGED_TEST_BITS_LEAK
  );
  assert.ok(testBitsFinding, 'Expected QKD_UNPURGED_TEST_BITS_LEAK finding');
  assert.strictEqual(testBitsFinding.ruleId, 'C-SEC-036');
  assert.strictEqual(testBitsFinding.severity, 'HIGH');
});

test('QkdProtocolAuditor - detects decoy-state yield calculation without bounds checks', () => {
  const code = fs.readFileSync(VULN_QKD_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdProtocolAuditor();
  const result = auditor.auditQkdProtocolAst(ast, VULN_QKD_FIXTURE, { source: code, lines: code.split('\n') });

  const decoyFinding = result.findings.find(
    (f) => f.findingType === QkdFindingType.QKD_DECOY_YIELD_DEFECT
  );
  assert.ok(decoyFinding, 'Expected QKD_DECOY_YIELD_DEFECT finding');
  assert.strictEqual(decoyFinding.ruleId, 'C-SEC-036');
});

test('QkdProtocolAuditor - detects unauthenticated classical sifting basis channel', () => {
  const code = fs.readFileSync(VULN_QKD_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdProtocolAuditor();
  const result = auditor.auditQkdProtocolAst(ast, VULN_QKD_FIXTURE, { source: code, lines: code.split('\n') });

  const siftingFinding = result.findings.find(
    (f) => f.findingType === QkdFindingType.QKD_INSECURE_SIFTING_CHANNEL
  );
  assert.ok(siftingFinding, 'Expected QKD_INSECURE_SIFTING_CHANNEL finding');
  assert.strictEqual(siftingFinding.ruleId, 'C-SEC-036');
});

test('QkdProtocolAuditor - verifies safe QKD fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_QKD_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new QkdProtocolAuditor();
  const result = auditor.auditQkdProtocolAst(ast, SAFE_QKD_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe QKD fixture must have 0 findings');
  assert.strictEqual(result.summary.totalQkdViolations, 0);
});

test('PhotonicEntropyAuditor - detects missing NIST SP 800-90B continuous health test', () => {
  const code = fs.readFileSync(VULN_PHOTONIC_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PhotonicEntropyAuditor();
  const result = auditor.auditPhotonicEntropyAst(ast, VULN_PHOTONIC_FIXTURE, { source: code, lines: code.split('\n') });

  const healthFinding = result.findings.find(
    (f) => f.findingType === PhotonicFindingType.PHOTONIC_MISSING_HEALTH_TEST
  );
  assert.ok(healthFinding, 'Expected PHOTONIC_MISSING_HEALTH_TEST finding');
  assert.strictEqual(healthFinding.ruleId, 'C-SEC-037');
  assert.strictEqual(healthFinding.severity, 'HIGH');
});

test('PhotonicEntropyAuditor - detects unconditioned raw photonic physical bias', () => {
  const code = fs.readFileSync(VULN_PHOTONIC_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PhotonicEntropyAuditor();
  const result = auditor.auditPhotonicEntropyAst(ast, VULN_PHOTONIC_FIXTURE, { source: code, lines: code.split('\n') });

  const biasFinding = result.findings.find(
    (f) => f.findingType === PhotonicFindingType.PHOTONIC_UNCONDITIONED_BIAS_LEAK
  );
  assert.ok(biasFinding, 'Expected PHOTONIC_UNCONDITIONED_BIAS_LEAK finding');
  assert.strictEqual(biasFinding.ruleId, 'C-SEC-037');
});

test('PhotonicEntropyAuditor - detects SPAD detector afterpulsing correlation without blanking window', () => {
  const code = fs.readFileSync(VULN_PHOTONIC_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PhotonicEntropyAuditor();
  const result = auditor.auditPhotonicEntropyAst(ast, VULN_PHOTONIC_FIXTURE, { source: code, lines: code.split('\n') });

  const afterpulseFinding = result.findings.find(
    (f) => f.findingType === PhotonicFindingType.PHOTONIC_AFTERPULSE_CORRELATION
  );
  assert.ok(afterpulseFinding, 'Expected PHOTONIC_AFTERPULSE_CORRELATION finding');
  assert.strictEqual(afterpulseFinding.ruleId, 'C-SEC-037');
});

test('PhotonicEntropyAuditor - verifies safe photonic entropy fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_PHOTONIC_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new PhotonicEntropyAuditor();
  const result = auditor.auditPhotonicEntropyAst(ast, SAFE_PHOTONIC_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe photonic fixture must have 0 findings');
  assert.strictEqual(result.summary.totalPhotonicViolations, 0);
});

test('QkdSafetyEngine - coordinates audit and synthesizes remediation helpers', () => {
  const engine = new QkdSafetyEngine();
  const qberGuard = engine.synthesizeQberGuard(0.11);
  assert.match(qberGuard, /QKD_MAX_QBER_THRESHOLD/);
  assert.match(qberGuard, /qkd_assert_qber_and_sanitize/);

  const healthGuard = engine.synthesizeSp80090bHealthGuard();
  assert.match(healthGuard, /sp80090b_continuous_health_check/);
  assert.match(healthGuard, /HEALTH_TEST_RCT_FAILED/);
  assert.match(healthGuard, /HEALTH_TEST_APT_FAILED/);

  const toeplitzExtractor = engine.synthesizeToeplitzExtractor();
  assert.match(toeplitzExtractor, /qkd_toeplitz_extract/);
});

test('Audit API - populates QKD and Photonic summary metrics', async () => {
  const result = await audit(path.resolve('fixtures/vulnerable'), {
    qkd: true,
    sastOnly: true,
  });

  assert.ok(result.summary.qkd, 'Expected summary.qkd metric block');
  assert.ok(result.summary.qkd.totalQkdPhotonicViolations >= 5, 'Expected at least 5 QKD/Photonic violations');
  assert.ok(result.summary.qkd.qberAbortViolations >= 1);
  assert.ok(result.summary.qkd.missingHealthTestViolations >= 1);
});

test('LSP Hover - provides prescriptive guidance for C-SEC-036 and C-SEC-037', () => {
  const md36 = formatHoverMarkdown({
    ruleId: 'C-SEC-036',
    title: 'QKD Sifting Protocol & QBER Threshold Bypass',
    cwe: 'CWE-754',
    owasp: 'A02:2026',
    findingType: 'QKD_UNABORTED_EXCESSIVE_QBER',
  });
  assert.match(md36, /C-SEC-036/);
  assert.match(md36, /Quantum Bit Error Rate/);

  const md37 = formatHoverMarkdown({
    ruleId: 'C-SEC-037',
    title: 'Photonic Entropy Source Predictability & Continuous Health Testing',
    cwe: 'CWE-338',
    owasp: 'A02:2026',
    findingType: 'PHOTONIC_MISSING_HEALTH_TEST',
  });
  assert.match(md37, /C-SEC-037/);
  assert.match(md37, /SP 800-90B/);
});

test('LSP CodeActions - generates QuickFixes for C-SEC-036 and C-SEC-037', () => {
  const docUri = 'file:///dummy_qkd.c';
  const text = '    double qber = errors / total;\n    sample_photonic_adc(raw, 256);\n';

  const actions36 = generateCodeActions(docUri, text, null, {
    diagnostics: [
      {
        range: { start: { line: 0, character: 4 }, end: { line: 0, character: 30 } },
        code: 'C-SEC-036',
        message: 'Unasserted QBER',
      },
    ],
  });
  assert.ok(actions36.length >= 1);
  assert.match(actions36[0].title, /QBER threshold abort guard/);

  const actions37 = generateCodeActions(docUri, text, null, {
    diagnostics: [
      {
        range: { start: { line: 1, character: 4 }, end: { line: 1, character: 30 } },
        code: 'C-SEC-037',
        message: 'Missing health test',
      },
    ],
  });
  assert.ok(actions37.length >= 1);
  assert.match(actions37[0].title, /SP 800-90B/);
});

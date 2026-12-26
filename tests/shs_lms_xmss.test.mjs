// Test Suite: Stateful Hash-Based Signature (LMS/XMSS) Parameter & One-Time Key Reuse Verifier (M27)
// RFC 8554 (LMS/HSS) & RFC 8391 (XMSS/XMSS-MT) Quantum-Resistant Verification
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import { preprocess } from '../src/core/c_preprocessor.mjs';
import {
  ShsSchemeType,
  OtsReuseFindingType,
  StatePersistenceFindingType,
  OtsKeyReuseAuditor,
  StatePersistenceAuditor,
  ShsSafetyEngine,
  runShsSafetyAudit,
} from '../src/shs/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';
import { formatConsoleReport, formatMarkdownReport } from '../src/reporters/index.mjs';
import { execFileSync } from 'node:child_process';

const VULN_OTS_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_056_shs_ots_key_reuse.c');
const SAFE_OTS_FIXTURE = path.resolve('fixtures/safe/c_sec_056_shs_ots_key_reuse.c');
const VULN_PERSIST_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_057_shs_state_persistence.c');
const SAFE_PERSIST_FIXTURE = path.resolve('fixtures/safe/c_sec_057_shs_state_persistence.c');

function parseFixture(filePath) {
  const code = fs.readFileSync(filePath, 'utf8');
  const pp = preprocess(code);
  const ast = parse(pp.preprocessedSource);
  return { code, ast, context: { source: code, lines: code.split(/\r?\n/) } };
}

test('OtsKeyReuseAuditor - detects static index 0 in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_OTS_FIXTURE);
  const auditor = new OtsKeyReuseAuditor();
  const result = auditor.auditOtsReuseAst(ast, VULN_OTS_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === OtsReuseFindingType.SHS_STATIC_SIGNING_INDEX
  );
  assert.ok(finding, 'Expected SHS_STATIC_SIGNING_INDEX finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-056');
  assert.strictEqual(finding.severity, 'CRITICAL');
  assert.strictEqual(finding.cwe, 'CWE-326');
  assert.match(finding.message, /static\/constant leaf index/);
  assert.ok(result.summary.staticSigningIndexViolations >= 1);
});

test('OtsKeyReuseAuditor - detects signature counter exhaustion in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_OTS_FIXTURE);
  const auditor = new OtsKeyReuseAuditor();
  const result = auditor.auditOtsReuseAst(ast, VULN_OTS_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === OtsReuseFindingType.SHS_SIGNATURE_COUNTER_EXHAUSTION
  );
  assert.ok(finding, 'Expected SHS_SIGNATURE_COUNTER_EXHAUSTION finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-056');
  assert.strictEqual(finding.severity, 'CRITICAL');
  assert.strictEqual(finding.cwe, 'CWE-754');
  assert.match(finding.message, /1ULL << h/);
  assert.ok(result.summary.counterExhaustionViolations >= 1);
});

test('OtsKeyReuseAuditor - detects invalid Winternitz and tree height parameters in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_OTS_FIXTURE);
  const auditor = new OtsKeyReuseAuditor();
  const result = auditor.auditOtsReuseAst(ast, VULN_OTS_FIXTURE, context);

  const findings = result.findings.filter(
    (f) => f.findingType === OtsReuseFindingType.SHS_PARAMETER_MISMATCH
  );
  assert.ok(findings.length >= 2, 'Expected at least 2 SHS_PARAMETER_MISMATCH findings');
  assert.ok(findings.some((f) => /Winternitz/i.test(f.title)), 'Expected Winternitz parameter error');
  assert.ok(findings.some((f) => /Tree Height/i.test(f.title)), 'Expected tree height error');
  assert.ok(result.summary.parameterMismatchViolations >= 2);
});

test('OtsKeyReuseAuditor - verifies safe fixture has zero C-SEC-056 findings', () => {
  const { ast, context } = parseFixture(SAFE_OTS_FIXTURE);
  const auditor = new OtsKeyReuseAuditor();
  const result = auditor.auditOtsReuseAst(ast, SAFE_OTS_FIXTURE, context);

  assert.strictEqual(result.findings.length, 0, 'Safe fixture must have 0 findings');
  assert.strictEqual(result.summary.totalOtsViolations, 0);
});

test('StatePersistenceAuditor - detects volatile index persistence omission in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_PERSIST_FIXTURE);
  const auditor = new StatePersistenceAuditor();
  const result = auditor.auditStatePersistenceAst(ast, VULN_PERSIST_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === StatePersistenceFindingType.SHS_STATE_PERSISTENCE_OMISSION
  );
  assert.ok(finding, 'Expected SHS_STATE_PERSISTENCE_OMISSION finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-057');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-354');
  assert.match(finding.message, /volatile memory without synchronizing state/);
  assert.ok(result.summary.statePersistenceOmissionViolations >= 1);
});

test('StatePersistenceAuditor - detects non-atomic state file flush without fsync in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_PERSIST_FIXTURE);
  const auditor = new StatePersistenceAuditor();
  const result = auditor.auditStatePersistenceAst(ast, VULN_PERSIST_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === StatePersistenceFindingType.SHS_NON_ATOMIC_STATE_FLUSH
  );
  assert.ok(finding, 'Expected SHS_NON_ATOMIC_STATE_FLUSH finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-057');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-367');
  assert.match(finding.message, /fsync\(\)\/fdatasync\(\)/);
  assert.ok(result.summary.nonAtomicFlushViolations >= 1);
});

test('StatePersistenceAuditor - detects concurrent signing race condition without mutex locking in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_PERSIST_FIXTURE);
  const auditor = new StatePersistenceAuditor();
  const result = auditor.auditStatePersistenceAst(ast, VULN_PERSIST_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === StatePersistenceFindingType.SHS_CONCURRENT_SIGNING_RACE
  );
  assert.ok(finding, 'Expected SHS_CONCURRENT_SIGNING_RACE finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-057');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-362');
  assert.match(finding.message, /mutex lock or utilizing atomic counter reservation/);
  assert.ok(result.summary.concurrentSigningRaceViolations >= 1);
});

test('StatePersistenceAuditor - verifies safe fixture has zero C-SEC-057 findings', () => {
  const { ast, context } = parseFixture(SAFE_PERSIST_FIXTURE);
  const auditor = new StatePersistenceAuditor();
  const result = auditor.auditStatePersistenceAst(ast, SAFE_PERSIST_FIXTURE, context);

  assert.strictEqual(result.findings.length, 0, 'Safe fixture must have 0 findings');
  assert.strictEqual(result.summary.totalStatePersistenceViolations, 0);
});

test('ShsSafetyEngine - coordinates audits and synthesizes safe atomic C11 signing routine', () => {
  const engine = new ShsSafetyEngine();
  const cCode = engine.synthesizeAtomicLmsSigningRoutine('lms');

  assert.match(cCode, /pthread_mutex_lock/);
  assert.match(cCode, /key->q >= \(1ULL << key->h\)/);
  assert.match(cCode, /commit_state_atomic/);
  assert.match(cCode, /fsync/);
  assert.match(cCode, /rename/);
  assert.match(cCode, /memset_s/);
});

test('ShsSafetyEngine - synthesizes verified parameter validation C11 routine', () => {
  const engine = new ShsSafetyEngine();
  const cCode = engine.synthesizeVerifiedXmssParameterValidation('lms');

  assert.match(cCode, /lms_validate_parameters/);
  assert.match(cCode, /tree_height != 5 && tree_height != 10/);
  assert.match(cCode, /winternitz_w != 1 && winternitz_w != 2/);
  assert.match(cCode, /xmss_validate_parameters/);
});

test('Audit API - integrates SHS options into result and summary', async () => {
  const result = await audit(VULN_OTS_FIXTURE, { shs: true });
  assert.ok(result.summary.shs, 'Expected result.summary.shs');
  assert.ok(result.summary.shs.totalShsViolations >= 3);
  assert.ok(result.shsResults, 'Expected result.shsResults');

  const report = formatConsoleReport(result.allFindings, result.summary);
  assert.match(report, /Stateful Hash-Based Signatures/);
  assert.match(report, /C-SEC-056/);

  const mdReport = formatMarkdownReport(result.allFindings, result.summary);
  assert.match(mdReport, /Stateful Hash-Based Signature/);
});

test('CLI - runs scan with --shs, --ots-reuse, --state-persistence, and --shs-scheme flags', () => {
  const nodeExe = process.execPath;
  const cliScript = path.resolve('bin/c-vulncore.mjs');

  const out = execFileSync(nodeExe, [
    cliScript,
    'scan',
    VULN_OTS_FIXTURE,
    '--shs',
    '--ots-reuse',
    '--shs-scheme',
    'lms',
    '--format',
    'json',
  ], { encoding: 'utf8' });

  const parsed = JSON.parse(out);
  assert.ok(parsed.findings.length >= 3);
  assert.ok(parsed.findings.some((f) => f.ruleId === 'C-SEC-056'));
});

test('LSP Hover - provides remediation guidance for C-SEC-056 and C-SEC-057', () => {
  const hover56 = formatHoverMarkdown({
    ruleId: 'C-SEC-056',
    title: 'OTS Key Reuse',
    cwe: 'CWE-326',
    owasp: 'A02:2026',
    cvss: { score: 9.8, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
    message: 'Test message',
  });
  assert.match(hover56, /RFC 8554/);
  assert.match(hover56, /1ULL << h/);

  const hover57 = formatHoverMarkdown({
    ruleId: 'C-SEC-057',
    title: 'State Persistence Race',
    cwe: 'CWE-362',
    owasp: 'A04:2026',
    cvss: { score: 8.5, severity: 'HIGH', vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N' },
    message: 'Test message',
  });
  assert.match(hover57, /fsync/);
  assert.match(hover57, /atomic/);
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-056 and C-SEC-057', () => {
  const uri = 'file:///dummy.c';
  const text = 'lms_sign(key, msg, len, 0);\nkey->q++;\n';
  const range = { start: { line: 0, character: 0 }, end: { line: 0, character: 25 } };

  const actions56 = generateCodeActions(uri, text, range, {
    diagnostics: [{
      code: 'C-SEC-056',
      message: 'Stateful Signature Invoked with Constant/Static OTS Index',
      range,
    }],
  });
  assert.ok(actions56.length >= 1);
  assert.match(actions56[0].title, /QuickFix/);
  assert.match(actions56[0].edit.changes[uri][0].newText, /1ULL << key->h/);

  const actions57 = generateCodeActions(uri, text, range, {
    diagnostics: [{
      code: 'C-SEC-057',
      message: 'Stateful Signature Private Index Advance Without Non-Volatile Persistence',
      range,
    }],
  });
  assert.ok(actions57.length >= 1);
  assert.match(actions57[0].title, /QuickFix/);
  assert.match(actions57[0].edit.changes[uri][0].newText, /pthread_mutex_lock/);
});

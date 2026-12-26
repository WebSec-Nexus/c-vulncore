// Test Suite: Continuous-Variable Quantum Key Distribution (CV-QKD) Verifier (M29)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  CvQkdFindingType,
  CvQkdProtocolType,
  CV_QKD_CONSTANTS,
  CvQkdAuditor,
  QkdSafetyEngine,
  runQkdSafetyAudit,
} from '../src/qkd/index.mjs';
import { rule as r60 } from '../src/rules/r60_cv_qkd_lo_tampering.mjs';
import { rule as r61 } from '../src/rules/r61_cv_qkd_excess_noise.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_LO_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_060_cv_qkd_lo_tampering.c');
const SAFE_LO_FIXTURE = path.resolve('fixtures/safe/c_sec_060_cv_qkd_lo_tampering.c');
const VULN_NOISE_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_061_cv_qkd_excess_noise.c');
const SAFE_NOISE_FIXTURE = path.resolve('fixtures/safe/c_sec_061_cv_qkd_excess_noise.c');

test('CvQkdAuditor - detects scheme for GMCS, LLO, and TLO', () => {
  const auditor = new CvQkdAuditor();
  assert.strictEqual(auditor.detectCvQkd(null, 'double lo_power = measure_lo(); homodyne_voltage = 1.0;'), 'CV_QKD_GMCS');
  assert.strictEqual(auditor.detectCvQkd(null, 'pilot_tone phase drift for llo qkd'), 'CV_QKD_LLO');
  assert.strictEqual(auditor.detectCvQkd(null, 'transmitted_local_oscillator tlo system'), 'CV_QKD_TLO');
  assert.strictEqual(auditor.detectCvQkd(null, 'classical socket send packet'), null);
});

test('CvQkdAuditor - unit: verifies finding types, protocol constants, and enum definitions', () => {
  assert.strictEqual(CvQkdFindingType.CV_QKD_LO_INTENSITY_TAMPERING, 'CV_QKD_LO_INTENSITY_TAMPERING');
  assert.strictEqual(CvQkdFindingType.CV_QKD_PHASE_NOISE_UNCOMPENSATED, 'CV_QKD_PHASE_NOISE_UNCOMPENSATED');
  assert.strictEqual(CvQkdFindingType.CV_QKD_DETECTOR_SATURATION_UNCHECKED, 'CV_QKD_DETECTOR_SATURATION_UNCHECKED');
  assert.strictEqual(CvQkdFindingType.CV_QKD_EXCESS_NOISE_UNCHECKED, 'CV_QKD_EXCESS_NOISE_UNCHECKED');
  assert.strictEqual(CvQkdFindingType.CV_QKD_SHOT_NOISE_UNCALIBRATED, 'CV_QKD_SHOT_NOISE_UNCALIBRATED');
  assert.strictEqual(CvQkdFindingType.CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED, 'CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED');

  assert.strictEqual(CV_QKD_CONSTANTS.MAX_EXCESS_NOISE_RATIO, 0.05);
  assert.strictEqual(CV_QKD_CONSTANTS.LO_POWER_TOLERANCE, 0.05);
  assert.strictEqual(CV_QKD_CONSTANTS.HOMODYNE_SATURATION_VOLTAGE, 2.0);
});

test('CvQkdAuditor - unit: verifies AST traversal vs regex scanning heuristics', () => {
  const auditor = new CvQkdAuditor();

  // Test scheme detection heuristics for additional variants
  assert.strictEqual(auditor.detectCvQkd(null, 'cv_qkd_heterodyne_detection();'), 'CV_QKD_HETERODYNE');
  assert.strictEqual(auditor.detectCvQkd(null, 'cv_qkd_generic_system();'), 'CV_QKD_GENERIC');

  // Test AST-based audit with null AST gracefully handled
  const nullAstResult = auditor.auditCvQkdAst(null, 'empty.c', { source: '' });
  assert.strictEqual(nullAstResult.findings.length, 0);
  assert.strictEqual(nullAstResult.summary.totalViolations, 0);

  // Test regex-based scheme detection without AST
  const scheme = auditor.detectCvQkd(null, '/* GMCS CV-QKD homodyne system */');
  assert.strictEqual(scheme, 'CV_QKD_GMCS');
});

test('CvQkdAuditor - detects all C-SEC-060 findings in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_LO_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new CvQkdAuditor();
  const result = auditor.auditCvQkdAst(ast, VULN_LO_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.summary.cvQkdDetected, true);
  assert.strictEqual(result.findings.length, 3, `Expected exactly 3 findings, got ${result.findings.length}`);

  const loFinding = result.findings.find(
    (f) => f.findingType === CvQkdFindingType.CV_QKD_LO_INTENSITY_TAMPERING
  );
  assert.ok(loFinding, 'Expected CV_QKD_LO_INTENSITY_TAMPERING');
  assert.strictEqual(loFinding.ruleId, 'C-SEC-060');
  assert.strictEqual(loFinding.severity, 'HIGH');
  assert.strictEqual(loFinding.cwe, 'CWE-319');
  assert.match(loFinding.message, /Local Oscillator/);

  const phaseFinding = result.findings.find(
    (f) => f.findingType === CvQkdFindingType.CV_QKD_PHASE_NOISE_UNCOMPENSATED
  );
  assert.ok(phaseFinding, 'Expected CV_QKD_PHASE_NOISE_UNCOMPENSATED');
  assert.strictEqual(phaseFinding.ruleId, 'C-SEC-060');
  assert.strictEqual(phaseFinding.severity, 'HIGH');
  assert.strictEqual(phaseFinding.cwe, 'CWE-327');
  assert.match(phaseFinding.message, /phase drift/i);

  const satFinding = result.findings.find(
    (f) => f.findingType === CvQkdFindingType.CV_QKD_DETECTOR_SATURATION_UNCHECKED
  );
  assert.ok(satFinding, 'Expected CV_QKD_DETECTOR_SATURATION_UNCHECKED');
  assert.strictEqual(satFinding.ruleId, 'C-SEC-060');
  assert.strictEqual(satFinding.severity, 'HIGH');
  assert.strictEqual(satFinding.cwe, 'CWE-399');
  assert.match(satFinding.message, /saturation/i);
});

test('CvQkdAuditor - verifies safe LO fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_LO_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new CvQkdAuditor();
  const result = auditor.auditCvQkdAst(ast, SAFE_LO_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe LO fixture must have 0 findings');
  assert.strictEqual(result.summary.totalViolations, 0);
  assert.strictEqual(result.summary.loIntensityTamperingViolations, 0);
  assert.strictEqual(result.summary.phaseNoiseViolations, 0);
  assert.strictEqual(result.summary.detectorSaturationViolations, 0);
});

test('CvQkdAuditor - detects all C-SEC-061 findings in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_NOISE_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new CvQkdAuditor();
  const result = auditor.auditCvQkdAst(ast, VULN_NOISE_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.summary.cvQkdDetected, true);
  assert.strictEqual(result.findings.length, 3, `Expected exactly 3 findings, got ${result.findings.length}`);

  const shotFinding = result.findings.find(
    (f) => f.findingType === CvQkdFindingType.CV_QKD_SHOT_NOISE_UNCALIBRATED
  );
  assert.ok(shotFinding, 'Expected CV_QKD_SHOT_NOISE_UNCALIBRATED');
  assert.strictEqual(shotFinding.ruleId, 'C-SEC-061');
  assert.strictEqual(shotFinding.severity, 'HIGH');
  assert.strictEqual(shotFinding.cwe, 'CWE-326');
  assert.match(shotFinding.message, /Vacuum state shot noise/);

  const noiseFinding = result.findings.find(
    (f) => f.findingType === CvQkdFindingType.CV_QKD_EXCESS_NOISE_UNCHECKED
  );
  assert.ok(noiseFinding, 'Expected CV_QKD_EXCESS_NOISE_UNCHECKED');
  assert.strictEqual(noiseFinding.ruleId, 'C-SEC-061');
  assert.strictEqual(noiseFinding.severity, 'HIGH');
  assert.strictEqual(noiseFinding.cwe, 'CWE-345');
  assert.match(noiseFinding.message, /excess noise/i);

  const capFinding = result.findings.find(
    (f) => f.findingType === CvQkdFindingType.CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED
  );
  assert.ok(capFinding, 'Expected CV_QKD_SECRET_KEY_CAPACITY_EXCEEDED');
  assert.strictEqual(capFinding.ruleId, 'C-SEC-061');
  assert.strictEqual(capFinding.severity, 'HIGH');
  assert.strictEqual(capFinding.cwe, 'CWE-393');
  assert.match(capFinding.message, /quantum uncertainty|secret key capacity/i);
});

test('CvQkdAuditor - verifies safe excess noise fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_NOISE_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new CvQkdAuditor();
  const result = auditor.auditCvQkdAst(ast, SAFE_NOISE_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe noise fixture must have 0 findings');
  assert.strictEqual(result.summary.totalViolations, 0);
  assert.strictEqual(result.summary.excessNoiseViolations, 0);
  assert.strictEqual(result.summary.shotNoiseViolations, 0);
  assert.strictEqual(result.summary.secretKeyCapacityViolations, 0);
});

test('Rule r60 - evaluates C-SEC-060 findings with CVSS 8.8 High', () => {
  const code = fs.readFileSync(VULN_LO_FIXTURE, 'utf8');
  const ast = parse(code);
  const context = { filePath: VULN_LO_FIXTURE, source: code, lines: code.split('\n') };

  const findings = r60.check(ast, context);
  assert.strictEqual(findings.length, 3);
  for (const f of findings) {
    assert.strictEqual(f.ruleId, 'C-SEC-060');
    assert.strictEqual(f.severity, 'HIGH');
  }
  assert.strictEqual(r60.cvss.score, 8.8);
  assert.strictEqual(r60.cvss.severity, 'HIGH');
});

test('Rule r61 - evaluates C-SEC-061 findings with CVSS 8.5 High', () => {
  const code = fs.readFileSync(VULN_NOISE_FIXTURE, 'utf8');
  const ast = parse(code);
  const context = { filePath: VULN_NOISE_FIXTURE, source: code, lines: code.split('\n') };

  const findings = r61.check(ast, context);
  assert.strictEqual(findings.length, 3);
  for (const f of findings) {
    assert.strictEqual(f.ruleId, 'C-SEC-061');
    assert.strictEqual(f.severity, 'HIGH');
  }
  assert.strictEqual(r61.cvss.score, 8.5);
  assert.strictEqual(r61.cvss.severity, 'HIGH');
});

test('QkdSafetyEngine - coordinates audit and synthesizes compilable C guards', () => {
  const engine = new QkdSafetyEngine();

  const code = fs.readFileSync(VULN_LO_FIXTURE, 'utf8');
  const ast = parse(code);
  const result = engine.auditAll(ast, VULN_LO_FIXTURE, { source: code, lines: code.split('\n') });

  assert.ok(result.findings.length > 0);
  assert.ok(result.summary.cvQkd);
  assert.strictEqual(result.summary.cvQkd.cvQkdDetected, true);

  const loGuard = engine.synthesizeLoIntensityAndPhaseCompensationGuard();
  assert.match(loGuard, /CV_QKD_EXPECTED_LO_POWER_MW/);
  assert.match(loGuard, /CV_QKD_HOMODYNE_SAT_VOLTAGE/);
  assert.match(loGuard, /cv_qkd_verify_lo_and_compensate/);

  const noiseGuard = engine.synthesizeExcessNoiseAndShotNoiseCalibrationGuard();
  assert.match(noiseGuard, /CV_QKD_MAX_EXCESS_NOISE_SNU/);
  assert.match(noiseGuard, /cv_qkd_assert_noise_and_key_capacity/);
});

test('Audit CLI/API - scans CV-QKD files and populates summary matrix', async () => {
  const resultLo = await audit(VULN_LO_FIXTURE, { qkd: true });
  assert.ok(resultLo.allFindings.length >= 3);
  assert.ok(resultLo.summary.qkd);
  assert.ok(resultLo.summary.qkd.cvQkdLoTamperingViolations >= 3);

  const resultNoise = await audit(VULN_NOISE_FIXTURE, { qkd: true });
  assert.ok(resultNoise.allFindings.length >= 3);
  assert.ok(resultNoise.summary.qkd);
  assert.ok(resultNoise.summary.qkd.cvQkdExcessNoiseViolations >= 3);
});

test('LSP Hover & Code Actions - provides guidance for C-SEC-060 and C-SEC-061', () => {
  const finding60 = {
    ruleId: 'C-SEC-060',
    title: 'CV-QKD Local Oscillator Intensity Tampering & Optical Blinding',
    file: VULN_LO_FIXTURE,
    line: 8,
    severity: 'HIGH',
    cwe: 'CWE-319',
    owasp: 'A02:2026 - Cryptographic Failures',
    cvss: { score: 8.8, severity: 'HIGH' },
  };

  const hover60 = formatHoverMarkdown(finding60);
  assert.match(hover60, /C-SEC-060/);
  assert.match(hover60, /Local Oscillator/i);

  const finding61 = {
    ruleId: 'C-SEC-061',
    title: 'CV-QKD Channel Excess Noise Bound Assertion Omission',
    file: VULN_NOISE_FIXTURE,
    line: 16,
    severity: 'HIGH',
    cwe: 'CWE-345',
    owasp: 'A02:2026 - Cryptographic Failures',
    cvss: { score: 8.5, severity: 'HIGH' },
  };

  const hover61 = formatHoverMarkdown(finding61);
  assert.match(hover61, /C-SEC-061/);
  assert.match(hover61, /excess noise/i);

  const actions60 = generateCodeActions(
    'file:///test.c',
    'double lo_power = measure_lo();',
    { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
    {
      diagnostics: [
        {
          code: 'C-SEC-060',
          message: 'Local Oscillator intensity unvalidated',
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
        },
      ],
    }
  );
  assert.ok(actions60.length > 0);
  assert.match(actions60[0].title, /Local Oscillator/i);

  const actions61 = generateCodeActions(
    'file:///test.c',
    'double excess_noise = calc_excess_noise();',
    { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
    {
      diagnostics: [
        {
          code: 'C-SEC-061',
          message: 'Channel excess noise unasserted',
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
        },
      ],
    }
  );
  assert.ok(actions61.length > 0);
  assert.match(actions61[0].title, /excess noise/i);
});

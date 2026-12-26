// Test Suite: Autonomous Real-Time Microcode Hardware Fault Injector & Transient Architectural Fuzzing Engine (M19)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  MicrocodeFaultType,
  MicrocodeArchType,
  MicrocodeFuzzer,
  BootromGlitchFindingType,
  BootromGlitchAuditor,
  MicrocodeSafetyEngine,
  runMicrocodeSafetyAudit,
} from '../src/microcode/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_MICROCODE_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_040_microcode_fault.c');
const SAFE_MICROCODE_FIXTURE = path.resolve('fixtures/safe/c_sec_040_microcode_fault.c');
const VULN_BOOTROM_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_041_bootrom_glitch.c');
const SAFE_BOOTROM_FIXTURE = path.resolve('fixtures/safe/c_sec_041_bootrom_glitch.c');

test('MicrocodeFuzzer - detects unprotected MSR sequence without serialization barrier', () => {
  const code = fs.readFileSync(VULN_MICROCODE_FIXTURE, 'utf8');
  const ast = parse(code);
  const fuzzer = new MicrocodeFuzzer();
  const result = fuzzer.auditMicrocodeGadgetsAst(ast, VULN_MICROCODE_FIXTURE, { source: code, lines: code.split('\n') });

  const msrFinding = result.findings.find(
    (f) => f.findingType === MicrocodeFaultType.UNPROTECTED_MSR_SEQUENCE
  );
  assert.ok(msrFinding, 'Expected UNPROTECTED_MSR_SEQUENCE finding');
  assert.strictEqual(msrFinding.ruleId, 'C-SEC-040');
  assert.strictEqual(msrFinding.severity, 'HIGH');
  assert.match(msrFinding.message, /serialization barrier/);
});

test('MicrocodeFuzzer - detects crypto assembly instruction without fault verification canary', () => {
  const code = fs.readFileSync(VULN_MICROCODE_FIXTURE, 'utf8');
  const ast = parse(code);
  const fuzzer = new MicrocodeFuzzer();
  const result = fuzzer.auditMicrocodeGadgetsAst(ast, VULN_MICROCODE_FIXTURE, { source: code, lines: code.split('\n') });

  const cryptoFinding = result.findings.find(
    (f) => f.findingType === MicrocodeFaultType.VOLTAGE_DROOP_REGISTER_FLIP
  );
  assert.ok(cryptoFinding, 'Expected VOLTAGE_DROOP_REGISTER_FLIP finding');
  assert.strictEqual(cryptoFinding.ruleId, 'C-SEC-040');
  assert.strictEqual(cryptoFinding.severity, 'HIGH');
});

test('MicrocodeFuzzer - verifies safe microcode fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_MICROCODE_FIXTURE, 'utf8');
  const ast = parse(code);
  const fuzzer = new MicrocodeFuzzer();
  const result = fuzzer.auditMicrocodeGadgetsAst(ast, SAFE_MICROCODE_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe microcode fixture must have 0 findings');
  assert.strictEqual(result.summary.totalMicrocodeViolations, 0);
});

test('BootromGlitchAuditor - detects single check decision gate in BootROM sequence', () => {
  const code = fs.readFileSync(VULN_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, VULN_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  const gateFinding = result.findings.find(
    (f) => f.findingType === BootromGlitchFindingType.BOOTROM_SINGLE_CHECK_GATE
  );
  assert.ok(gateFinding, 'Expected BOOTROM_SINGLE_CHECK_GATE finding');
  assert.strictEqual(gateFinding.ruleId, 'C-SEC-041');
  assert.strictEqual(gateFinding.severity, 'HIGH');
  assert.strictEqual(gateFinding.cvss.score, 8.6);
});

test('BootromGlitchAuditor - detects trivial status variable vulnerable to voltage droop flip', () => {
  const code = fs.readFileSync(VULN_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, VULN_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  const statusFinding = result.findings.find(
    (f) => f.findingType === BootromGlitchFindingType.BOOTROM_TRIVIAL_STATUS_VARIABLE
  );
  assert.ok(statusFinding, 'Expected BOOTROM_TRIVIAL_STATUS_VARIABLE finding');
  assert.strictEqual(statusFinding.ruleId, 'C-SEC-041');
});

test('BootromGlitchAuditor - detects unprotected eFuse readout loop without step counter', () => {
  const code = fs.readFileSync(VULN_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, VULN_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  const fuseFinding = result.findings.find(
    (f) => f.findingType === BootromGlitchFindingType.BOOTROM_UNPROTECTED_FUSE_LOOP
  );
  assert.ok(fuseFinding, 'Expected BOOTROM_UNPROTECTED_FUSE_LOOP finding');
  assert.strictEqual(fuseFinding.ruleId, 'C-SEC-041');
});

test('BootromGlitchAuditor - detects missing temporal jitter delay in bootrom authentication', () => {
  const code = fs.readFileSync(VULN_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, VULN_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  const jitterFinding = result.findings.find(
    (f) => f.findingType === BootromGlitchFindingType.BOOTROM_MISSING_TEMPORAL_JITTER
  );
  assert.ok(jitterFinding, 'Expected BOOTROM_MISSING_TEMPORAL_JITTER finding');
  assert.strictEqual(jitterFinding.ruleId, 'C-SEC-041');
});

test('BootromGlitchAuditor - verifies safe bootrom fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, SAFE_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe bootrom fixture must have 0 findings');
  assert.strictEqual(result.summary.totalGlitchViolations, 0);
});

test('MicrocodeSafetyEngine - coordinates audit and synthesizes remediation helpers', () => {
  const engine = new MicrocodeSafetyEngine();
  const gateStub = engine.synthesizeHardenedBootGate('verify_boot');
  assert.ok(gateStub.includes('BOOT_TOKEN_VALID'));
  assert.ok(gateStub.includes('0x55AA55AAU'));
  assert.ok(gateStub.includes('step_counter'));

  const fenceX86 = engine.synthesizeMicrocodeFence('x86_64');
  assert.ok(fenceX86.includes('lfence'));

  const fenceArm = engine.synthesizeMicrocodeFence('arm64');
  assert.ok(fenceArm.includes('isb'));
  assert.ok(fenceArm.includes('dsb ish'));

  const jitterStub = engine.synthesizeJitterDelay();
  assert.ok(jitterStub.includes('bootrom_insert_temporal_jitter'));
});

test('LSP Hover - provides remediation guidance for C-SEC-040 and C-SEC-041', () => {
  const hover40 = formatHoverMarkdown({
    ruleId: 'C-SEC-040',
    title: 'Transient Microcode Fault Injection Susceptibility',
    cwe: 'CWE-1256',
    owasp: 'A02:2026',
    severity: 'HIGH',
    cvss: { score: 8.2, severity: 'HIGH' },
    message: 'MSR write lacks speculative serialization barrier.',
  });
  assert.match(hover40, /C-SEC-040/);
  assert.match(hover40, /lfence/);

  const hover41 = formatHoverMarkdown({
    ruleId: 'C-SEC-041',
    title: 'Bootrom Glitch Window Exposure',
    cwe: 'CWE-1256',
    owasp: 'A02:2026',
    severity: 'HIGH',
    cvss: { score: 8.6, severity: 'HIGH' },
    message: 'Single-check branch gate vulnerable to clock glitch.',
  });
  assert.match(hover41, /C-SEC-041/);
  assert.match(hover41, /dual-rail/i);
});

test('LSP Code Actions - provides QuickFix for C-SEC-040 and C-SEC-041', () => {
  const actions40 = generateCodeActions('file:///test.c', 'wrmsr;', { start: { line: 0, character: 0 }, end: { line: 0, character: 6 } }, {
    diagnostics: [
      {
        code: 'C-SEC-040',
        message: 'MSR write lacks serialization',
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 6 } },
      },
    ],
  });
  assert.ok(actions40.length > 0);
  assert.match(actions40[0].title, /QuickFix/);
  assert.match(actions40[0].edit.changes['file:///test.c'][0].newText, /lfence/);

  const actions41 = generateCodeActions('file:///test.c', 'if (res == SUCCESS) {', { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } }, {
    diagnostics: [
      {
        code: 'C-SEC-041',
        message: 'Single branch condition gate',
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
      },
    ],
  });
  assert.ok(actions41.length > 0);
  assert.match(actions41[0].title, /QuickFix/);
  assert.match(actions41[0].edit.changes['file:///test.c'][0].newText, /dual-rail/i);
});

test('Audit - CLI & API populates microcode summary metrics', async () => {
  const res = await audit(VULN_MICROCODE_FIXTURE, { microcode: true });
  assert.ok(res.summary.microcode, 'summary.microcode should be defined');
  assert.ok(res.summary.microcode.microcodeFaultViolations > 0);
  assert.ok(res.summary.microcode.glitchVulnerabilityScore > 0);
});

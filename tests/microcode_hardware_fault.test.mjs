// Test Suite: Enterprise Microcode Hardware Fault & Transient Architectural Subsystem (M19)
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
  assert.match(msrFinding.message, /critical privileged CPU registers\/MSR/);
});

test('MicrocodeFuzzer - detects cryptographic assembly lacking fault canary verification', () => {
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
  assert.match(cryptoFinding.message, /Cryptographic assembly acceleration instruction/);
});

test('MicrocodeFuzzer - detects critical privilege transition lacking serialization barriers', () => {
  const code = fs.readFileSync(VULN_MICROCODE_FIXTURE, 'utf8');
  const ast = parse(code);
  const fuzzer = new MicrocodeFuzzer();
  const result = fuzzer.auditMicrocodeGadgetsAst(ast, VULN_MICROCODE_FIXTURE, { source: code, lines: code.split('\n') });

  const privFinding = result.findings.find(
    (f) => f.findingType === MicrocodeFaultType.MICROCODE_SERIALIZATION_OMISSION
  );
  assert.ok(privFinding, 'Expected MICROCODE_SERIALIZATION_OMISSION finding');
  assert.strictEqual(privFinding.ruleId, 'C-SEC-040');
  assert.strictEqual(privFinding.severity, 'HIGH');
  assert.match(privFinding.message, /switch_privilege_mode/);
});

test('MicrocodeFuzzer - verifies safe microcode fixture has zero C-SEC-040 findings', () => {
  const code = fs.readFileSync(SAFE_MICROCODE_FIXTURE, 'utf8');
  const ast = parse(code);
  const fuzzer = new MicrocodeFuzzer();
  const result = fuzzer.auditMicrocodeGadgetsAst(ast, SAFE_MICROCODE_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe fixture should have zero findings');
  assert.strictEqual(result.summary.totalMicrocodeViolations, 0);
});

test('MicrocodeFuzzer - accurately detects CPU microarchitecture targets', () => {
  const fuzzer = new MicrocodeFuzzer();
  assert.strictEqual(fuzzer.detectArch('wrmsr; lfence;'), MicrocodeArchType.X86_64);
  assert.strictEqual(fuzzer.detectArch('smc #0; isb; dsb ish;'), MicrocodeArchType.ARM64);
  assert.strictEqual(fuzzer.detectArch('sret; fence.i; csrrw a0, sstatus, a1;'), MicrocodeArchType.RISCV);
  assert.strictEqual(fuzzer.detectArch('int a = 42;'), MicrocodeArchType.GENERIC_HW);
});

test('BootromGlitchAuditor - detects single check decision gates on cryptographic verification', () => {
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
  assert.match(gateFinding.message, /single branch condition without dual-rail redundancy/);
});

test('BootromGlitchAuditor - detects trivial binary status variables in boot authorization', () => {
  const code = fs.readFileSync(VULN_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, VULN_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  const tokenFinding = result.findings.find(
    (f) => f.findingType === BootromGlitchFindingType.BOOTROM_TRIVIAL_STATUS_VARIABLE
  );
  assert.ok(tokenFinding, 'Expected BOOTROM_TRIVIAL_STATUS_VARIABLE finding');
  assert.strictEqual(tokenFinding.ruleId, 'C-SEC-041');
  assert.strictEqual(tokenFinding.severity, 'HIGH');
  assert.match(tokenFinding.message, /trivial binary\/single-bit state/);
});

test('BootromGlitchAuditor - detects unprotected eFuse readout loops', () => {
  const code = fs.readFileSync(VULN_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, VULN_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  const loopFinding = result.findings.find(
    (f) => f.findingType === BootromGlitchFindingType.BOOTROM_UNPROTECTED_FUSE_LOOP
  );
  assert.ok(loopFinding, 'Expected BOOTROM_UNPROTECTED_FUSE_LOOP finding');
  assert.strictEqual(loopFinding.ruleId, 'C-SEC-041');
  assert.strictEqual(loopFinding.severity, 'HIGH');
  assert.match(loopFinding.message, /eFuse security reading loop/);
});

test('BootromGlitchAuditor - detects missing temporal jitter delay in secure boot routine', () => {
  const code = fs.readFileSync(VULN_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, VULN_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  const jitterFinding = result.findings.find(
    (f) => f.findingType === BootromGlitchFindingType.BOOTROM_MISSING_TEMPORAL_JITTER
  );
  assert.ok(jitterFinding, 'Expected BOOTROM_MISSING_TEMPORAL_JITTER finding');
  assert.strictEqual(jitterFinding.ruleId, 'C-SEC-041');
  assert.strictEqual(jitterFinding.severity, 'HIGH');
  assert.match(jitterFinding.message, /deterministic execution timing without random jitter delay/);
});

test('BootromGlitchAuditor - verifies safe bootrom fixture has zero C-SEC-041 findings', () => {
  const code = fs.readFileSync(SAFE_BOOTROM_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new BootromGlitchAuditor();
  const result = auditor.auditBootromGlitchAst(ast, SAFE_BOOTROM_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe fixture should have zero findings');
  assert.strictEqual(result.summary.totalGlitchViolations, 0);
});

test('MicrocodeSafetyEngine - coordinates full audit and computes composite GVS', () => {
  const code = fs.readFileSync(VULN_MICROCODE_FIXTURE, 'utf8');
  const ast = parse(code);
  const engine = new MicrocodeSafetyEngine();
  const { findings, summary } = engine.auditAll(ast, VULN_MICROCODE_FIXTURE, { source: code, lines: code.split('\n') });

  assert.ok(findings.length > 0);
  assert.strictEqual(summary.detectedArch, MicrocodeArchType.X86_64);
  assert.ok(summary.microcode.glitchVulnerabilityScore > 0);
});

test('MicrocodeSafetyEngine - synthesizes compilable C anti-glitch gates, fences, and jitter delays', () => {
  const engine = new MicrocodeSafetyEngine();

  const bootGateC = engine.synthesizeHardenedBootGate('image_verify');
  assert.match(bootGateC, /#define BOOT_TOKEN_VALID\s+0x55AA55AAU/);
  assert.match(bootGateC, /volatile uint32_t step_counter;/);
  assert.match(bootGateC, /primary_token \^ ctx->inverted_token/);

  const x86FenceC = engine.synthesizeMicrocodeFence('x86_64');
  assert.match(x86FenceC, /lfence/);
  assert.match(x86FenceC, /microcode_assert_state_x86/);

  const armFenceC = engine.synthesizeMicrocodeFence('arm64');
  assert.match(armFenceC, /dsb ish/);
  assert.match(armFenceC, /isb/);
  assert.match(armFenceC, /csdb/);

  const jitterC = engine.synthesizeJitterDelay();
  assert.match(jitterC, /bootrom_insert_temporal_jitter/);
  assert.match(jitterC, /pause/);
});

test('LSP Hover - provides remediation guidance for C-SEC-040 and C-SEC-041', () => {
  const hover40 = formatHoverMarkdown({
    ruleId: 'C-SEC-040',
    title: 'Transient Microcode Fault Injection Susceptibility',
    cwe: 'CWE-1256',
    cvss: { score: 8.2, severity: 'HIGH' },
  });
  assert.match(hover40, /C-SEC-040/);
  assert.match(hover40, /lfence/);
  assert.match(hover40, /architectural barrier/);

  const hover41 = formatHoverMarkdown({
    ruleId: 'C-SEC-041',
    title: 'Bootrom Glitch Window Exposure',
    cwe: 'CWE-1256',
    cvss: { score: 8.6, severity: 'HIGH' },
  });
  assert.match(hover41, /C-SEC-041/);
  assert.match(hover41, /dual-rail/);
  assert.match(hover41, /Hamming/);
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-040 and C-SEC-041', () => {
  const diag40 = {
    code: 'C-SEC-040',
    message: 'Unprotected MSR write',
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
  };
  const docText40 = '__asm__ volatile("wrmsr" : : "c"(msr));';
  const actions40 = generateCodeActions('file:///test.c', docText40, diag40.range, {
    diagnostics: [diag40],
  });
  assert.ok(actions40.length > 0);
  assert.match(actions40[0].title, /speculative serialization barriers/);
  assert.match(actions40[0].edit.changes['file:///test.c'][0].newText, /lfence/);

  const diag41 = {
    code: 'C-SEC-041',
    message: 'Single branch glitch skip',
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 30 } },
  };
  const docText41 = 'if (verify_sig() == 0) {';
  const actions41 = generateCodeActions('file:///test.c', docText41, diag41.range, {
    diagnostics: [diag41],
  });
  assert.ok(actions41.length > 0);
  assert.match(actions41[0].title, /dual-rail anti-glitch verification gate/);
  assert.match(actions41[0].edit.changes['file:///test.c'][0].newText, /c1 \^ c2/);
});

test('Audit API - populates microcode summary metrics on vulnerable scan', async () => {
  const result = await audit(VULN_MICROCODE_FIXTURE, { microcode: true });
  assert.ok(result.summary.microcode);
  assert.ok(result.summary.microcode.totalMicrocodeBootromViolations > 0);
  assert.ok(result.summary.microcode.microcodeFaultViolations > 0);
  assert.strictEqual(result.summary.microcode.detectedArch, MicrocodeArchType.X86_64);
});

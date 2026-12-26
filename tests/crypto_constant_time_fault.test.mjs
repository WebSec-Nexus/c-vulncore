// Unit & Integration Tests: Cryptographic Constant-Time & Fault Injection Verification (v2.8.0)
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ConstantTimeAuditor,
  ConstantTimeFindingType,
  FaultInjectionAuditor,
  FaultInjectionFindingType,
  CryptoSafetyEngine,
  runCryptoSafetyAudit,
} from '../src/crypto/index.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const vulnerableCtFixture = path.resolve('fixtures/vulnerable/c_sec_028_crypto_constant_time.c');
const safeCtFixture = path.resolve('fixtures/safe/c_sec_028_crypto_constant_time.c');
const vulnerableFiFixture = path.resolve('fixtures/vulnerable/c_sec_029_fault_injection.c');
const safeFiFixture = path.resolve('fixtures/safe/c_sec_029_fault_injection.c');

test('ConstantTimeAuditor - detects variable-time memcmp on sensitive MAC in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableCtFixture);

  const memcmpFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-028' && f.timingViolationType === ConstantTimeFindingType.INSECURE_MEMCMP_SECRET
  );
  assert.ok(memcmpFinding, 'Expected C-SEC-028 finding for variable-time memcmp');
  assert.equal(memcmpFinding.severity, 'HIGH');
  assert.equal(memcmpFinding.cwe, 'CWE-208');
  assert.equal(memcmpFinding.callee, 'memcmp');
  assert.match(memcmpFinding.message, /variable-time buffer comparison/i);
});

test('ConstantTimeAuditor - detects early-exit timing loop comparing secret buffers in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableCtFixture);

  const loopFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-028' && f.timingViolationType === ConstantTimeFindingType.EARLY_EXIT_TIMING_LOOP
  );
  assert.ok(loopFinding, 'Expected C-SEC-028 finding for early-exit timing loop');
  assert.equal(loopFinding.severity, 'HIGH');
  assert.match(loopFinding.message, /Early-exit loop comparing cryptographic buffer/i);
});

test('ConstantTimeAuditor - detects secret-dependent branching in cryptographic function in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableCtFixture);

  const branchFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-028' && f.timingViolationType === ConstantTimeFindingType.SECRET_DEPENDENT_BRANCH
  );
  assert.ok(branchFinding, 'Expected C-SEC-028 finding for secret-dependent branch');
  assert.equal(branchFinding.severity, 'HIGH');
  assert.match(branchFinding.message, /Secret-dependent branch condition/i);
});

test('ConstantTimeAuditor - verifies safe fixture has zero C-SEC-028 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeCtFixture);

  const ctFindings = findings.filter((f) => f.ruleId === 'C-SEC-028');
  assert.equal(ctFindings.length, 0, 'Safe fixture should have exactly 0 C-SEC-028 findings');
});

test('FaultInjectionAuditor - detects single-check security gate in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableFiFixture);

  const gateFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-029' && f.faultViolationType === FaultInjectionFindingType.SINGLE_CHECK_SECURITY_GATE
  );
  assert.ok(gateFinding, 'Expected C-SEC-029 finding for single-check security gate');
  assert.equal(gateFinding.severity, 'HIGH');
  assert.equal(gateFinding.cwe, 'CWE-1256');
  assert.match(gateFinding.message, /Single-check critical security gate/i);
});

test('FaultInjectionAuditor - detects single-bit boolean security flag in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableFiFixture);

  const flagFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-029' && f.faultViolationType === FaultInjectionFindingType.SINGLE_BIT_SECURITY_FLAG
  );
  assert.ok(flagFinding, 'Expected C-SEC-029 finding for single-bit boolean flag');
  assert.equal(flagFinding.variable, 'is_admin');
  assert.match(flagFinding.message, /Single-bit boolean variable/i);
});

test('FaultInjectionAuditor - detects unhardened cryptographic round loop in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableFiFixture);

  const loopFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-029' && f.faultViolationType === FaultInjectionFindingType.UNHARDENED_CRYPTO_LOOP_ROUNDS
  );
  assert.ok(loopFinding, 'Expected C-SEC-029 finding for unhardened crypto round loop');
  assert.equal(loopFinding.loopVariable, 'round');
  assert.match(loopFinding.message, /Cryptographic round loop variable 'round' in function 'aes_cipher_rounds' lacks iteration counter verification/i);
});

test('FaultInjectionAuditor - detects unverified RSA-CRT signature return in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableFiFixture);

  const crtFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-029' && f.faultViolationType === FaultInjectionFindingType.RSA_CRT_UNVERIFIED_SIGNATURE
  );
  assert.ok(crtFinding, 'Expected C-SEC-029 finding for RSA-CRT unverified signature return');
  assert.match(crtFinding.message, /RSA-CRT computation in function 'rsa_sign_crt_operation' returns signature without public exponent verification/i);
});

test('FaultInjectionAuditor - verifies safe fixture has zero C-SEC-029 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeFiFixture);

  const fiFindings = findings.filter((f) => f.ruleId === 'C-SEC-029');
  assert.equal(fiFindings.length, 0, 'Safe fixture should have exactly 0 C-SEC-029 findings');
});

test('FaultInjectionAuditor - measures in-memory DFA glitch resilience score divergence', () => {
  const ruleManager = new RuleManager();
  ruleManager.auditFile(vulnerableFiFixture);
  const vulnCryptoRes = ruleManager.getCryptoResults().find((r) => r.type === 'FAULT_INJECTION');

  assert.ok(vulnCryptoRes, 'Expected FAULT_INJECTION crypto result');
  assert.ok(vulnCryptoRes.dfaSimulation.simulatedFaults > 0, 'Expected simulated faults > 0');
  assert.ok(vulnCryptoRes.dfaSimulation.glitchResilienceScore < 50.0, 'Unhardened code should have low glitch resilience');

  const safeManager = new RuleManager();
  safeManager.auditFile(safeFiFixture);
  const safeCryptoRes = safeManager.getCryptoResults().find((r) => r.type === 'FAULT_INJECTION');
  assert.ok(safeCryptoRes, 'Expected safe FAULT_INJECTION crypto result');
  assert.ok(safeCryptoRes.dfaSimulation.glitchResilienceScore >= 80.0, 'Hardened code should have high glitch resilience');
});

test('CryptoSafetyEngine - coordinates audit and synthesizes remediation templates', () => {
  const engine = new CryptoSafetyEngine();

  const memcmpSnippet = engine.synthesizeConstantTimeMemcmp();
  assert.match(memcmpSnippet, /c_vulncore_constant_time_memcmp/);
  assert.match(memcmpSnippet, /diff \|= \(pa\[i\] \^ pb\[i\]\)/);

  const doubleCheckSnippet = engine.synthesizeDoubleCheckGuard('is_valid == 1', 'launch_firmware();');
  assert.match(doubleCheckSnippet, /volatile uint32_t __tok1/);
  assert.match(doubleCheckSnippet, /\(__tok1 \^ __tok2\) == 0/);

  const hammingSnippet = engine.synthesizeHammingStatePattern('SECURE');
  assert.match(hammingSnippet, /0x5A5A5A5AU/);
  assert.match(hammingSnippet, /0xA5A5A5A5U/);

  const crtSnippet = engine.synthesizeRsaCrtVerification('sig', 'hash', 'pub_key');
  assert.match(crtSnippet, /rsa_public_verify\(sig, hash, pub_key\)/);
});

test('Audit - CLI & API populates crypto summary and DFA simulation metrics', async () => {
  const result = await audit(vulnerableCtFixture, { crypto: true });
  assert.ok(result.summary.crypto, 'Expected crypto summary');
  assert.ok(result.summary.crypto.constantTimeLeaks > 0, 'Expected constant-time leaks count > 0');

  const resultFi = await audit(vulnerableFiFixture, { crypto: true });
  assert.ok(resultFi.summary.crypto, 'Expected crypto summary for fault injection');
  assert.ok(resultFi.summary.crypto.faultInjectionViolations > 0, 'Expected fault injection violations count > 0');
  assert.ok(resultFi.summary.crypto.dfaSimulation.simulatedFaults > 0, 'Expected simulated faults');
});

test('LSP Hover - provides remediation guidance for C-SEC-028 and C-SEC-029', () => {
  const hoverCt = formatHoverMarkdown({
    ruleId: 'C-SEC-028',
    title: 'Cryptographic Non-Constant-Time Secret Flow & Timing Leak',
    severity: 'HIGH',
    timingViolationType: ConstantTimeFindingType.INSECURE_MEMCMP_SECRET,
  });
  assert.match(hoverCt, /C-SEC-028/);
  assert.match(hoverCt, /CRYPTO_memcmp/);
  assert.match(hoverCt, /Timing Side-Channel/);

  const hoverFi = formatHoverMarkdown({
    ruleId: 'C-SEC-029',
    title: 'Fault Injection Glitch Susceptibility & Unhardened Decision Flow',
    severity: 'HIGH',
    faultViolationType: FaultInjectionFindingType.SINGLE_CHECK_SECURITY_GATE,
  });
  assert.match(hoverFi, /C-SEC-029/);
  assert.match(hoverFi, /temporal redundancy/);
  assert.match(hoverFi, /Fault Injection Model/);
});

test('LSP Code Actions - provides QuickFix for C-SEC-028 and C-SEC-029', () => {
  const uri = 'file:///test.c';
  const textCt = '    if (memcmp(mac, expected, 32) == 0) return 1;';
  const diagCt = {
    code: 'C-SEC-028',
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 45 } },
  };
  const fixesCt = generateCodeActions(uri, textCt, diagCt.range, { diagnostics: [diagCt] });
  assert.ok(fixesCt.length >= 1, 'Expected quickfix for C-SEC-028');
  assert.match(fixesCt[0].title, /CRYPTO_memcmp/);

  const textFi = '    if (is_admin) { grant_access(); }';
  const diagFi = {
    code: 'C-SEC-029',
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 35 } },
  };
  const fixesFi = generateCodeActions(uri, textFi, diagFi.range, { diagnostics: [diagFi] });
  assert.ok(fixesFi.length >= 1, 'Expected quickfix for C-SEC-029');
  assert.match(fixesFi[0].title, /redundant double-check/);
});

test('CLI - runs scan with --crypto and --glitch-simulate flags', () => {
  const cliPath = path.resolve('bin/c-vulncore.mjs');
  const stdout = execFileSync('node', [cliPath, 'scan', vulnerableFiFixture, '--crypto', '--glitch-simulate'], {
    encoding: 'utf8',
  });
  assert.match(stdout, /C-SEC-029/);
  assert.match(stdout, /Differential Fault Analysis \(DFA\) Glitch Simulation/);
  assert.match(stdout, /Glitch Resilience Score/);
});

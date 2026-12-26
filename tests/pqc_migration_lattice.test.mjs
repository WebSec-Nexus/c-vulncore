// Unit & Integration Tests: Post-Quantum Cryptography Migration & Lattice Parameter Static Auditor (v3.0.0)
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  PqcMigrationAuditor,
  PqcMigrationFindingType,
  PqcSchemeType,
  LatticeNttAuditor,
  LatticeNttFindingType,
  PqcSafetyEngine,
  runPqcSafetyAudit,
} from '../src/pqc/index.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const vulnerablePqcFixture = path.resolve('fixtures/vulnerable/c_sec_032_pqc_migration.c');
const safePqcFixture = path.resolve('fixtures/safe/c_sec_032_pqc_migration.c');
const vulnerableLatticeFixture = path.resolve('fixtures/vulnerable/c_sec_033_lattice_ntt.c');
const safeLatticeFixture = path.resolve('fixtures/safe/c_sec_033_lattice_ntt.c');

test('PqcMigrationAuditor - detects classical quantum-vulnerable public key deprecation', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePqcFixture);

  const classicalFindings = findings.filter(
    (f) => f.ruleId === 'C-SEC-032' && f.pqcViolationType === PqcMigrationFindingType.CLASSICAL_PUBLIC_KEY_DEPRECATION
  );
  assert.ok(classicalFindings.length >= 2, 'Expected at least 2 classical deprecation findings (RSA and ECC)');
  assert.equal(classicalFindings[0].severity, 'HIGH');
  assert.equal(classicalFindings[0].cwe, 'CWE-327');
  assert.match(classicalFindings[0].message, /vulnerable to polynomial-time Shor's quantum computing attacks/i);
});

test('PqcMigrationAuditor - detects non-standard ML-KEM parameters (modulus & dimension)', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePqcFixture);

  const modFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-032' && f.pqcViolationType === PqcMigrationFindingType.MLKEM_PARAMETER_MISMATCH && /KYBER_Q/i.test(f.message)
  );
  assert.ok(modFinding, 'Expected finding for non-standard KYBER_Q modulus');
  assert.match(modFinding.message, /FIPS 203 strictly specifies standard lattice modulus q = 3329/i);

  const dimFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-032' && f.pqcViolationType === PqcMigrationFindingType.MLKEM_PARAMETER_MISMATCH && /KYBER_K/i.test(f.message)
  );
  assert.ok(dimFinding, 'Expected finding for non-standard KYBER_K dimension');
  assert.match(dimFinding.message, /require k in \{2, 3, 4\}/i);
});

test('PqcMigrationAuditor - detects ML-KEM decapsulation missing implicit rejection', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePqcFixture);

  const implicitFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-032' && f.pqcViolationType === PqcMigrationFindingType.MLKEM_MISSING_IMPLICIT_REJECTION
  );
  assert.ok(implicitFinding, 'Expected C-SEC-032 finding for ML-KEM missing implicit rejection');
  assert.equal(implicitFinding.severity, 'CRITICAL');
  assert.match(implicitFinding.message, /FIPS 203 strictly requires constant-time implicit rejection/i);
});

test('PqcMigrationAuditor - detects ML-DSA verification missing infinity norm bound check', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerablePqcFixture);

  const normFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-032' && f.pqcViolationType === PqcMigrationFindingType.MLDSA_UNCHECKED_NORM_BOUND
  );
  assert.ok(normFinding, 'Expected C-SEC-032 finding for ML-DSA unchecked norm bound');
  assert.equal(normFinding.severity, 'CRITICAL');
  assert.match(normFinding.message, /omits the mandatory infinity norm check/i);
});

test('PqcMigrationAuditor - verifies safe PQC fixture has zero C-SEC-032 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safePqcFixture);

  const c32Findings = findings.filter((f) => f.ruleId === 'C-SEC-032');
  assert.equal(c32Findings.length, 0, 'Safe fixture should have zero C-SEC-032 findings');
});

test('LatticeNttAuditor - detects variable-time lattice modular reduction branch', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableLatticeFixture);

  const modBranch = findings.find(
    (f) => f.ruleId === 'C-SEC-033' && f.latticeViolationType === LatticeNttFindingType.NTT_VARIABLE_TIME_REDUCTION
  );
  assert.ok(modBranch, 'Expected C-SEC-033 finding for variable-time modular reduction branch');
  assert.equal(modBranch.severity, 'HIGH');
  assert.equal(modBranch.cwe, 'CWE-208');
  assert.match(modBranch.message, /Variable-time modular reduction branch detected/i);
});

test('LatticeNttAuditor - detects branching centered modular reduction sign-leakage', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableLatticeFixture);

  const centeredBranch = findings.find(
    (f) => f.ruleId === 'C-SEC-033' && f.latticeViolationType === LatticeNttFindingType.NTT_BRANCHING_CENTERED_REDUCTION
  );
  assert.ok(centeredBranch, 'Expected C-SEC-033 finding for branching centered reduction');
  assert.equal(centeredBranch.severity, 'HIGH');
  assert.equal(centeredBranch.cwe, 'CWE-385');
  assert.match(centeredBranch.message, /Branching centered modular reduction detected/i);
});

test('LatticeNttAuditor - detects non-constant-time Barrett reduction function', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableLatticeFixture);

  const barrettFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-033' && f.latticeViolationType === LatticeNttFindingType.NTT_VARIABLE_TIME_BARRETT
  );
  assert.ok(barrettFinding, 'Expected C-SEC-033 finding for non-constant-time Barrett reduction');
  assert.match(barrettFinding.message, /Modular reduction function .* contains conditional branches/i);
});

test('LatticeNttAuditor - detects unblinded secret key polynomial multiplication when requested', () => {
  const manager = new RuleManager({ auditBlinding: true });
  const findings = manager.auditFile(vulnerableLatticeFixture);

  const unblindedFinding = findings.find(
    (f) => f.ruleId === 'C-SEC-033' && f.latticeViolationType === LatticeNttFindingType.LATTICE_UNBLINDED_SECRET_POLYNOMIAL
  );
  assert.ok(unblindedFinding, 'Expected C-SEC-033 finding for unblinded secret polynomial multiplication');
  assert.equal(unblindedFinding.severity, 'MEDIUM');
  assert.match(unblindedFinding.message, /without masking or blinding/i);
});

test('LatticeNttAuditor - verifies safe lattice fixture has zero C-SEC-033 findings', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeLatticeFixture);

  const c33Findings = findings.filter((f) => f.ruleId === 'C-SEC-033');
  assert.equal(c33Findings.length, 0, 'Safe fixture should have zero C-SEC-033 findings');
});

test('PqcSafetyEngine - scheme classification and remediation synthesizers', () => {
  const engine = new PqcSafetyEngine();

  assert.equal(engine.detectPqcScheme('void hybrid_init() { x25519_mlkem768_keypair(); }'), PqcSchemeType.HYBRID_PQC);
  assert.equal(engine.detectPqcScheme('void mlkem_ops() { mlkem768_keypair(); }'), PqcSchemeType.ML_KEM);
  assert.equal(engine.detectPqcScheme('void mldsa_ops() { mldsa65_sign(); }'), PqcSchemeType.ML_DSA);
  assert.equal(engine.detectPqcScheme('void slhdsa_ops() { slhdsa_shake_128s_sign(); }'), PqcSchemeType.SLH_DSA);
  assert.equal(engine.detectPqcScheme('void legacy_ops() { RSA_generate_key_ex(); }'), PqcSchemeType.CLASSICAL_LEGACY);

  // Test synthesizers
  const hybridCode = engine.synthesizeHybridKemWrapper('X25519', 'ML-KEM-768');
  assert.match(hybridCode, /derive_hybrid_session_key/);
  assert.match(hybridCode, /EVP_PKEY_HKDF/);

  const barrettCode = engine.synthesizeConstantTimeBarrettReduction(3329);
  assert.match(barrettCode, /ct_barrett_reduce_q3329/);
  assert.match(barrettCode, /20159/);

  const centeredCode = engine.synthesizeConstantTimeCenteredReduction(3329);
  assert.match(centeredCode, /ct_centered_reduce_q3329/);
  assert.match(centeredCode, /diff >> 15/);

  const implicitCode = engine.synthesizeImplicitRejectionDecapsulation('ML-KEM-768');
  assert.match(implicitCode, /mlkem_implicit_reject_select/);
  assert.match(implicitCode, /shake256_kdf/);

  const normCode = engine.synthesizeNormBoundVerification('ML-DSA-65');
  assert.match(normCode, /mldsa_verify_norm_bound/);
  assert.match(normCode, /gamma1 - beta/);
});

test('LSP Hover - provides enriched guidance and badges for C-SEC-032 and C-SEC-033', () => {
  const hover32 = formatHoverMarkdown({
    ruleId: 'C-SEC-032',
    title: 'Post-Quantum Transition Deprecation',
    severity: 'HIGH',
    cwe: 'CWE-327',
    owasp: 'A02:2026 - Cryptographic Failures',
    pqcViolationType: PqcMigrationFindingType.CLASSICAL_PUBLIC_KEY_DEPRECATION,
    pqcScheme: PqcSchemeType.CLASSICAL_LEGACY,
    cvss: { score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
    message: 'Classical RSA algorithm vulnerable to Shor quantum algorithm',
  });

  assert.match(hover32, /PQC Migration.*CLASSICAL_LEGACY/);
  assert.match(hover32, /CLASSICAL_PUBLIC_KEY_DEPRECATION/);
  assert.match(hover32, /ML-KEM/);

  const hover33 = formatHoverMarkdown({
    ruleId: 'C-SEC-033',
    title: 'Variable-Time Lattice Modular Reduction',
    severity: 'HIGH',
    cwe: 'CWE-208',
    owasp: 'A02:2026 - Cryptographic Failures',
    latticeViolationType: LatticeNttFindingType.NTT_VARIABLE_TIME_REDUCTION,
    cvss: { score: 7.4, vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N' },
    message: 'Variable-time modular reduction branch leaks coefficients',
  });

  assert.match(hover33, /Lattice NTT Side-Channel.*NTT_VARIABLE_TIME_REDUCTION/);
  assert.match(hover33, /ct_barrett_reduce_q3329/);
});

test('LSP CodeActions - synthesizes QuickFix for C-SEC-032 and C-SEC-033', () => {
  const docUri = 'file:///test/pqc.c';
  const docText = '    if (memcmp(ct, c_prime, 1088) != 0) return -1;\n    if (val >= 3329) val -= 3329;\n';

  const diag32 = {
    code: 'C-SEC-032',
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 50 } },
    message: 'Missing implicit rejection',
  };
  const actions32 = generateCodeActions(docUri, docText, null, { diagnostics: [diag32] });
  assert.ok(actions32.length > 0, 'Expected QuickFix action for C-SEC-032');
  assert.match(actions32[0].title, /Apply FIPS 203 constant-time implicit rejection/i);

  const diag33 = {
    code: 'C-SEC-033',
    range: { start: { line: 1, character: 4 }, end: { line: 1, character: 34 } },
    message: 'Variable-time reduction branch',
  };
  const actions33 = generateCodeActions(docUri, docText, null, { diagnostics: [diag33] });
  assert.ok(actions33.length > 0, 'Expected QuickFix action for C-SEC-033');
  assert.match(actions33[0].title, /Replace variable-time reduction with branchless constant-time Barrett reduction/i);
});

test('Audit - CLI & API populates PQC summary metrics', async () => {
  const result = await audit(vulnerablePqcFixture, {
    pqc: true,
  });

  assert.ok(result.summary.pqc, 'Expected summary.pqc object');
  assert.ok(result.summary.pqc.totalPqcViolations > 0);
  assert.ok(result.summary.pqc.pqcMigrationViolations > 0);

  // CLI execution verification
  const stdout = execFileSync(
    process.execPath,
    ['bin/c-vulncore.mjs', vulnerablePqcFixture, '--pqc', '--format', 'json'],
    { encoding: 'utf8' }
  );
  const parsed = JSON.parse(stdout);
  assert.ok(parsed.summary.pqc);
  assert.ok(parsed.findings.some((f) => f.ruleId === 'C-SEC-032'));
});

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  ZkConstraintAuditor,
  ZkConstraintFindingType,
  WitnessSoundnessAuditor,
  WitnessSoundnessFindingType,
  ZkSafetyEngine,
  ZkFrameworkType,
} from '../src/zk/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';
import { audit } from '../src/index.mjs';

const vulnConstraintFixturePath = path.resolve('fixtures/vulnerable/c_sec_044_zk_underconstrained.cpp');
const safeConstraintFixturePath = path.resolve('fixtures/safe/c_sec_044_zk_underconstrained.cpp');
const vulnWitnessFixturePath = path.resolve('fixtures/vulnerable/c_sec_045_zk_witness_soundness.cpp');
const safeWitnessFixturePath = path.resolve('fixtures/safe/c_sec_045_zk_witness_soundness.cpp');

test('ZkConstraintAuditor - detects under-constrained finite field division in vulnerable fixture', () => {
  const auditor = new ZkConstraintAuditor();
  const code = fs.readFileSync(vulnConstraintFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditZkConstraintAst(ast, vulnConstraintFixturePath, { source: code });

  assert.ok(result.summary.zkAudited);
  assert.ok(result.summary.underconstrainedDivisions > 0);
  const divFinding = result.findings.find(
    (f) => f.type === ZkConstraintFindingType.ZK_UNDERCONSTRAINED_DIVISION
  );
  assert.ok(divFinding);
  assert.equal(divFinding.ruleId, 'C-SEC-044');
  assert.equal(divFinding.severity, 'CRITICAL');
  assert.equal(divFinding.divisor, 'divisor_b');
});

test('ZkConstraintAuditor - detects unconstrained intermediate polynomial gate in vulnerable fixture', () => {
  const auditor = new ZkConstraintAuditor();
  const code = fs.readFileSync(vulnConstraintFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditZkConstraintAst(ast, vulnConstraintFixturePath, { source: code });

  assert.ok(result.summary.unconstrainedGates > 0);
  const gateFinding = result.findings.find(
    (f) => f.type === ZkConstraintFindingType.ZK_UNCONSTRAINED_POLYNOMIAL_GATE
  );
  assert.ok(gateFinding);
  assert.equal(gateFinding.ruleId, 'C-SEC-044');
  assert.equal(gateFinding.severity, 'HIGH');
  assert.equal(gateFinding.signal, 'out_gate');
});

test('ZkConstraintAuditor - detects custom gate high-degree overflow', () => {
  const auditor = new ZkConstraintAuditor();
  const code = `
// PlonK Custom Gate
void custom_gate(PlonkGate* gate) {
    int degree = 5;
    gate->evaluate();
}
`;
  const ast = parse(code);
  const result = auditor.auditZkConstraintAst(ast, 'plonk_gate.cpp', { source: code });

  assert.ok(result.summary.highDegreeOverflows > 0);
  const degFinding = result.findings.find(
    (f) => f.type === ZkConstraintFindingType.ZK_HIGH_DEGREE_GATE_OVERFLOW
  );
  assert.ok(degFinding);
  assert.equal(degFinding.degree, 5);
});

test('ZkConstraintAuditor - verifies safe ZK circuit fixture has zero findings', () => {
  const auditor = new ZkConstraintAuditor();
  const code = fs.readFileSync(safeConstraintFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditZkConstraintAst(ast, safeConstraintFixturePath, { source: code });

  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.totalZkConstraintViolations, 0);
});

test('WitnessSoundnessAuditor - detects witness calculation bitwise extraction desync without range check', () => {
  const auditor = new WitnessSoundnessAuditor();
  const code = fs.readFileSync(vulnWitnessFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditWitnessSoundnessAst(ast, vulnWitnessFixturePath, { source: code });

  assert.ok(result.summary.witnessAudited);
  assert.ok(result.summary.witnessConstraintDesyncs > 0);
  const desyncFinding = result.findings.find(
    (f) => f.type === WitnessSoundnessFindingType.ZK_WITNESS_CONSTRAINT_DESYNC
  );
  assert.ok(desyncFinding);
  assert.equal(desyncFinding.ruleId, 'C-SEC-045');
  assert.equal(desyncFinding.severity, 'HIGH');
});

test('WitnessSoundnessAuditor - detects unconstrained private boolean signal lacking R1CS boolean constraint', () => {
  const auditor = new WitnessSoundnessAuditor();
  const code = fs.readFileSync(vulnWitnessFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditWitnessSoundnessAst(ast, vulnWitnessFixturePath, { source: code });

  assert.ok(result.summary.unconstrainedPrivateSignals > 0);
  const signalFinding = result.findings.find(
    (f) => f.type === WitnessSoundnessFindingType.ZK_UNCONSTRAINED_PRIVATE_SIGNAL
  );
  assert.ok(signalFinding);
  assert.equal(signalFinding.ruleId, 'C-SEC-045');
  assert.equal(signalFinding.signalName, 'secret_flag_bit');
});

test('WitnessSoundnessAuditor - detects unsound dynamic branching in witness generation routine', () => {
  const auditor = new WitnessSoundnessAuditor();
  const code = `
void calcWitness_branching(FrElement* signal) {
    if (witness_val > 100) {
        signal[1] = 1;
    }
}
`;
  const ast = parse(code);
  const result = auditor.auditWitnessSoundnessAst(ast, 'witness.cpp', { source: code });

  assert.ok(result.summary.unsoundWitnessBranches > 0);
  const branchFinding = result.findings.find(
    (f) => f.type === WitnessSoundnessFindingType.ZK_UNSOUND_WITNESS_BRANCH
  );
  assert.ok(branchFinding);
  assert.equal(branchFinding.ruleId, 'C-SEC-045');
});

test('WitnessSoundnessAuditor - verifies safe witness fixture has zero findings', () => {
  const auditor = new WitnessSoundnessAuditor();
  const code = fs.readFileSync(safeWitnessFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditWitnessSoundnessAst(ast, safeWitnessFixturePath, { source: code });

  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.totalWitnessSoundnessViolations, 0);
});

test('ZkSafetyEngine - coordinates audit and synthesizes compilable remediation helpers', () => {
  const engine = new ZkSafetyEngine();
  const code = fs.readFileSync(vulnConstraintFixturePath, 'utf8');
  const ast = parse(code);
  const result = engine.auditZk(ast, vulnConstraintFixturePath, { source: code });

  assert.equal(result.framework, ZkFrameworkType.CIRCOM_R1CS);
  assert.ok(result.findings.length > 0);
  assert.ok(result.summary.zkRiskScore > 0);

  // Test Synthesizers
  const divGuard = engine.synthesizeNonZeroDivisorGuard('divisor_b');
  assert.ok(divGuard.includes('Fr_isZero(&divisor_b)'));
  assert.ok(divGuard.includes('cs->enforce_constraint(&divisor_b, &divisor_b_inv, &Fr_one)'));

  const boolConstraint = engine.synthesizeBooleanConstraint('flag_bit');
  assert.ok(boolConstraint.includes('Fr_sub(&one_sub_flag_bit, &Fr_one, &flag_bit)'));
  assert.ok(boolConstraint.includes('cs->enforce_constraint(&flag_bit, &one_sub_flag_bit, &Fr_zero)'));

  const r1cs = engine.synthesizeR1CSConstraint('sigA', 'sigB', 'sigC');
  assert.ok(r1cs.includes('cs->enforce_constraint(&sigA, &sigB, &sigC)'));

  const range = engine.synthesizeRangeCheck('val', 64);
  assert.ok(range.includes('check_range(val, 64)'));
});

test('Audit - CLI & API populates ZK summary metrics and findings', async () => {
  const result = await audit(vulnConstraintFixturePath, { zk: true });

  assert.ok(result.summary.zk);
  assert.ok(result.summary.zk.totalZkViolations > 0);
  assert.ok(result.summary.zk.underconstrainedDivisions > 0);
  assert.ok(result.summary.zk.unconstrainedGates > 0);
  assert.equal(result.summary.zk.detectedFramework, 'CIRCOM_R1CS');
  assert.ok(result.zkResults);
});

test('LSP Hover - provides remediation guidance for C-SEC-044 and C-SEC-045', () => {
  const hover44 = formatHoverMarkdown({
    ruleId: 'C-SEC-044',
    title: 'ZK Under-Constrained Polynomial Gate Vulnerability',
    zkFramework: 'CIRCOM_R1CS',
    cwe: 'CWE-682',
    cvss: { score: 8.8, severity: 'HIGH' },
    message: 'Divisor lacks non-zero check',
  });
  assert.ok(hover44.includes('C-SEC-044'));
  assert.ok(hover44.includes('CIRCOM_R1CS'));
  assert.ok(hover44.includes('assert(!Fr_isZero'));

  const hover45 = formatHoverMarkdown({
    ruleId: 'C-SEC-045',
    title: 'Prover Witness Soundness Defect & Constraint Desync',
    zkFramework: 'CIRCOM_R1CS',
    cwe: 'CWE-682',
    cvss: { score: 8.5, severity: 'HIGH' },
    message: 'Witness calculation performs bit-level extraction without range proof',
  });
  assert.ok(hover45.includes('C-SEC-045'));
  assert.ok(hover45.includes('check_range'));
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-044 and C-SEC-045', () => {
  const docUri = 'file:///workspace/circuit.cpp';
  const docText = '    Fr_div(&quot, &a, &b);\n    signal[3].v[0] = (raw >> 4) & 1;\n';
  const diag44 = {
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 25 } },
    code: 'C-SEC-044',
    message: 'Under-constrained division',
  };
  const diag45 = {
    range: { start: { line: 1, character: 4 }, end: { line: 1, character: 35 } },
    code: 'C-SEC-045',
    message: 'Witness constraint desync',
  };

  const actions44 = generateCodeActions(docUri, docText, diag44.range, { diagnostics: [diag44] });
  assert.ok(actions44.length > 0);
  assert.ok(actions44[0].title.includes('Assert non-zero divisor'));
  assert.ok(actions44[0].edit.changes[docUri][0].newText.includes('Fr_isZero'));

  const actions45 = generateCodeActions(docUri, docText, diag45.range, { diagnostics: [diag45] });
  assert.ok(actions45.length > 0);
  assert.ok(actions45[0].title.includes('Enforce R1CS boolean constraint'));
  assert.ok(actions45[0].edit.changes[docUri][0].newText.includes('check_range'));
});

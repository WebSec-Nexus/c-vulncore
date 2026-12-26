import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  audit,
  parse,
  NeuromorphicModelType,
  SpikeFindingType,
  MemristorFindingType,
  NEUROMORPHIC_CONSTANTS,
  SpikePotentialAuditor,
  MemristorDriftAuditor,
  NeuromorphicSafetyEngine,
  runNeuromorphicSafetyAudit,
  formatConsoleReport,
  formatMarkdownReport,
  formatSarifReport,
} from '../src/index.mjs';
import { rule as r64 } from '../src/rules/r64_neuromorphic_spike_potential_overflow.mjs';
import { rule as r65 } from '../src/rules/r65_memristor_conductance_drift.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_SPIKE_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_064_neuromorphic_spike_potential_overflow.c');
const SAFE_SPIKE_FIXTURE = path.resolve('fixtures/safe/c_sec_064_neuromorphic_spike_potential_overflow.c');
const VULN_MEMRISTOR_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_065_memristor_conductance_drift.c');
const SAFE_MEMRISTOR_FIXTURE = path.resolve('fixtures/safe/c_sec_065_memristor_conductance_drift.c');

test('SpikePotentialAuditor - detects C-SEC-064 defects in vulnerable fixture', () => {
  const source = fs.readFileSync(VULN_SPIKE_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new SpikePotentialAuditor();
  const res = auditor.auditSpikePotentialAst(ast, VULN_SPIKE_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.spikeAudited, true);
  assert.ok(res.findings.length >= 3);

  const types = new Set(res.findings.map((f) => f.findingType));
  assert.ok(types.has(SpikeFindingType.SPIKE_POTENTIAL_INTEGER_OVERFLOW));
  assert.ok(types.has(SpikeFindingType.REFRACTORY_PERIOD_BYPASS));
  assert.ok(types.has(SpikeFindingType.MEMBRANE_RESET_OMISSION));

  for (const f of res.findings) {
    assert.equal(f.ruleId, 'C-SEC-064');
  }
});

test('SpikePotentialAuditor - produces 0 findings on safe fixture', () => {
  const source = fs.readFileSync(SAFE_SPIKE_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new SpikePotentialAuditor();
  const res = auditor.auditSpikePotentialAst(ast, SAFE_SPIKE_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.spikeAudited, true);
  assert.equal(res.findings.length, 0);
});

test('MemristorDriftAuditor - detects C-SEC-065 defects in vulnerable fixture', () => {
  const source = fs.readFileSync(VULN_MEMRISTOR_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new MemristorDriftAuditor();
  const res = auditor.auditMemristorDriftAst(ast, VULN_MEMRISTOR_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.memristorAudited, true);
  assert.ok(res.findings.length >= 3);

  const types = new Set(res.findings.map((f) => f.findingType));
  assert.ok(types.has(MemristorFindingType.MEMRISTOR_CONDUCTANCE_DRIFT_UNCHECKED));
  assert.ok(types.has(MemristorFindingType.WRITE_VERIFY_PULSE_OMISSION));
  assert.ok(types.has(MemristorFindingType.RESISTANCE_STATE_ON_OFF_RATIO_COLLAPSE));

  for (const f of res.findings) {
    assert.equal(f.ruleId, 'C-SEC-065');
  }
});

test('MemristorDriftAuditor - produces 0 findings on safe fixture', () => {
  const source = fs.readFileSync(SAFE_MEMRISTOR_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new MemristorDriftAuditor();
  const res = auditor.auditMemristorDriftAst(ast, SAFE_MEMRISTOR_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.memristorAudited, true);
  assert.equal(res.findings.length, 0);
});

test('NeuromorphicSafetyEngine - coordinates audit and runs runNeuromorphicSafetyAudit', () => {
  const source = fs.readFileSync(VULN_SPIKE_FIXTURE, 'utf8');
  const ast = parse(source);
  const engine = new NeuromorphicSafetyEngine({ neuromorphicModel: NeuromorphicModelType.LIF });
  const res = engine.audit(ast, VULN_SPIKE_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.neuromorphicAudited, true);
  assert.equal(res.summary.neuromorphicModel, 'lif');
  assert.ok(res.findings.length > 0);

  const directRes = runNeuromorphicSafetyAudit(ast, VULN_SPIKE_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });
  assert.equal(directRes.summary.totalViolations, res.summary.totalViolations);
});

test('NeuromorphicSafetyEngine - synthesizes hardened C11 neuromorphic and memristor safety helpers', () => {
  const engine = new NeuromorphicSafetyEngine();
  const lifCode = engine.synthesizeSaturatingLifNeuronStep();
  assert.ok(lifCode.includes('lif_neuron_step_secure'));
  assert.ok(lifCode.includes('__builtin_add_overflow'));
  assert.ok(lifCode.includes('LIF_REFRACTORY_TICKS'));
  assert.ok(lifCode.includes('LIF_V_RESET'));

  const memristorCode = engine.synthesizeVerifiedMemristorWritePulse();
  assert.ok(memristorCode.includes('memristor_program_and_verify'));
  assert.ok(memristorCode.includes('MEMRISTOR_MIN_HRS_LRS_RATIO'));
  assert.ok(memristorCode.includes('MEMRISTOR_MAX_RETRIES'));

  const stdpCode = engine.synthesizeStdpBoundedWeightUpdate();
  assert.ok(stdpCode.includes('synapse_stdp_update_secure'));
  assert.ok(stdpCode.includes('STDP_W_MAX'));
  assert.ok(stdpCode.includes('STDP_W_MIN'));
  assert.ok(stdpCode.includes('powf'));
});

test('Rules r64 and r65 - verify CVSS metadata and rule execution', () => {
  assert.equal(r64.id, 'C-SEC-064');
  assert.equal(r64.cwe, 'CWE-190');
  assert.equal(r64.cvss.score, 8.5);
  assert.equal(r64.cvss.severity, 'HIGH');

  assert.equal(r65.id, 'C-SEC-065');
  assert.equal(r65.cwe, 'CWE-399');
  assert.equal(r65.cvss.score, 8.8);
  assert.equal(r65.cvss.severity, 'HIGH');

  const sourceSpike = fs.readFileSync(VULN_SPIKE_FIXTURE, 'utf8');
  const astSpike = parse(sourceSpike);
  const contextSpike = { filePath: VULN_SPIKE_FIXTURE, source: sourceSpike, lines: sourceSpike.split(/\r?\n/) };
  const findingsR64 = r64.check(astSpike, contextSpike);
  assert.ok(findingsR64.length > 0);
  assert.ok(contextSpike.neuromorphicResults.length > 0);

  const sourceMem = fs.readFileSync(VULN_MEMRISTOR_FIXTURE, 'utf8');
  const astMem = parse(sourceMem);
  const contextMem = { filePath: VULN_MEMRISTOR_FIXTURE, source: sourceMem, lines: sourceMem.split(/\r?\n/) };
  const findingsR65 = r65.check(astMem, contextMem);
  assert.ok(findingsR65.length > 0);
});

test('Audit API & Reporters - populates summary.neuromorphic and formats Console/Markdown/SARIF', async () => {
  const result = await audit(VULN_SPIKE_FIXTURE, { neuromorphic: true });
  assert.ok(result.summary.neuromorphic);
  assert.ok(result.summary.neuromorphic.totalNeuromorphicViolations > 0);
  assert.ok(result.summary.neuromorphic.spikeViolations > 0);

  const consoleOut = formatConsoleReport(result.findings, result.summary);
  assert.ok(consoleOut.includes('Neuromorphic & Synaptic Memristor Safety'));
  assert.ok(consoleOut.includes('C-SEC-064'));

  const mdOut = formatMarkdownReport(result.findings, result.summary);
  assert.ok(mdOut.includes('Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Matrix'));
  assert.ok(mdOut.includes('C-SEC-064'));

  const sarifOut = formatSarifReport(result.findings, result.summary);
  const sarifObj = JSON.parse(sarifOut);
  assert.equal(sarifObj.version, '2.1.0');
  assert.ok(sarifObj.runs[0].results.some((r) => r.ruleId === 'C-SEC-064'));
});

test('LSP Hover & Code Actions - provides remediation guidance for C-SEC-064 and C-SEC-065', () => {
  const hover64 = formatHoverMarkdown({
    ruleId: 'C-SEC-064',
    title: 'Neuromorphic Spike Potential Overflow Defect',
    cwe: 'CWE-190',
    cvss: { score: 8.5, severity: 'HIGH', vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H' },
    message: 'Membrane potential accumulation lacks saturation check',
  });
  assert.ok(hover64.includes('C-SEC-064'));
  assert.ok(hover64.includes('saturating'));
  assert.ok(hover64.includes('refractory'));

  const hover65 = formatHoverMarkdown({
    ruleId: 'C-SEC-065',
    title: 'Synaptic Memristor Conductance State Drift Invariant Violation',
    cwe: 'CWE-399',
    cvss: { score: 8.8, severity: 'HIGH', vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H' },
    message: 'Memristive crossbar read omits drift compensation',
  });
  assert.ok(hover65.includes('C-SEC-065'));
  assert.ok(hover65.includes('drift compensation'));

  const dummyDoc = 'fixtures/vulnerable/c_sec_064_neuromorphic_spike_potential_overflow.c';
  const dummyText = '    neuron->v_mem += weight * spike_input;\n';
  const diag64 = {
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 30 } },
    code: 'C-SEC-064',
    message: 'Membrane potential integration lacks saturating arithmetic',
  };
  const actions64 = generateCodeActions('file:///' + dummyDoc, dummyText, diag64.range, { diagnostics: [diag64] });
  assert.ok(actions64.length > 0);
  assert.ok(actions64[0].title.includes('saturating potential accumulation'));

  const diag65 = {
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 30 } },
    code: 'C-SEC-065',
    message: 'Memristor conductance read lacks drift compensation',
  };
  const actions65 = generateCodeActions('file:///' + dummyDoc, dummyText, diag65.range, { diagnostics: [diag65] });
  assert.ok(actions65.length > 0);
  assert.ok(actions65[0].title.includes('drift calibration'));
});

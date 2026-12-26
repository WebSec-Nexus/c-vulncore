// Test Suite: Formally-Verified Neural Weights & AI Model Sandboxing Engine (M18)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  TensorDimFindingType,
  AiFrameworkType,
  TensorDimensionAuditor,
  AiSandboxFindingType,
  ModelSandboxAuditor,
  NeuralSafetyEngine,
  runNeuralSafetyAudit,
} from '../src/neural/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_TENSOR_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_038_neural_tensor_dim.c');
const SAFE_TENSOR_FIXTURE = path.resolve('fixtures/safe/c_sec_038_neural_tensor_dim.c');
const VULN_SANDBOX_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_039_ai_runtime_sandbox.c');
const SAFE_SANDBOX_FIXTURE = path.resolve('fixtures/safe/c_sec_039_ai_runtime_sandbox.c');

test('TensorDimensionAuditor - detects unchecked tensor dimension multiplication overflow', () => {
  const code = fs.readFileSync(VULN_TENSOR_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorDimensionAuditor();
  const result = auditor.auditTensorDimensionsAst(ast, VULN_TENSOR_FIXTURE, { source: code, lines: code.split('\n') });

  const dimFinding = result.findings.find(
    (f) => f.findingType === TensorDimFindingType.NEURAL_TENSOR_DIM_OVERFLOW
  );
  assert.ok(dimFinding, 'Expected NEURAL_TENSOR_DIM_OVERFLOW finding');
  assert.strictEqual(dimFinding.ruleId, 'C-SEC-038');
  assert.strictEqual(dimFinding.severity, 'HIGH');
  assert.match(dimFinding.message, /multiplies dimension factors/);
});

test('TensorDimensionAuditor - detects quantization stride calculation defect', () => {
  const code = fs.readFileSync(VULN_TENSOR_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorDimensionAuditor();
  const result = auditor.auditTensorDimensionsAst(ast, VULN_TENSOR_FIXTURE, { source: code, lines: code.split('\n') });

  const strideFinding = result.findings.find(
    (f) => f.findingType === TensorDimFindingType.NEURAL_QUANTIZATION_STRIDE_OVERFLOW
  );
  assert.ok(strideFinding, 'Expected NEURAL_QUANTIZATION_STRIDE_OVERFLOW finding');
  assert.strictEqual(strideFinding.ruleId, 'C-SEC-038');
  assert.strictEqual(strideFinding.severity, 'HIGH');
});

test('TensorDimensionAuditor - detects adversarial dequantization table out-of-bounds lookup', () => {
  const code = fs.readFileSync(VULN_TENSOR_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorDimensionAuditor();
  const result = auditor.auditTensorDimensionsAst(ast, VULN_TENSOR_FIXTURE, { source: code, lines: code.split('\n') });

  const dequantFinding = result.findings.find(
    (f) => f.findingType === TensorDimFindingType.NEURAL_ADVERSARIAL_DEQUANT_OOB
  );
  assert.ok(dequantFinding, 'Expected NEURAL_ADVERSARIAL_DEQUANT_OOB finding');
  assert.strictEqual(dequantFinding.ruleId, 'C-SEC-038');
  assert.strictEqual(dequantFinding.severity, 'HIGH');
});

test('TensorDimensionAuditor - verifies safe tensor fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_TENSOR_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorDimensionAuditor();
  const result = auditor.auditTensorDimensionsAst(ast, SAFE_TENSOR_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe tensor fixture must have 0 findings');
  assert.strictEqual(result.summary.totalTensorViolations, 0);
});

test('ModelSandboxAuditor - detects custom op dynamic load without signature verification', () => {
  const code = fs.readFileSync(VULN_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new ModelSandboxAuditor();
  const result = auditor.auditModelSandboxAst(ast, VULN_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  const loadFinding = result.findings.find(
    (f) => f.findingType === AiSandboxFindingType.AI_UNSANDBOXED_CUSTOM_OP_LOAD
  );
  assert.ok(loadFinding, 'Expected AI_UNSANDBOXED_CUSTOM_OP_LOAD finding');
  assert.strictEqual(loadFinding.ruleId, 'C-SEC-039');
  assert.strictEqual(loadFinding.severity, 'CRITICAL');
  assert.strictEqual(loadFinding.cvss.score, 9.3);
});

test('ModelSandboxAuditor - detects unsandboxed host memory writes in AI kernel context', () => {
  const code = fs.readFileSync(VULN_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new ModelSandboxAuditor();
  const result = auditor.auditModelSandboxAst(ast, VULN_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  const escapeFinding = result.findings.find(
    (f) => f.findingType === AiSandboxFindingType.AI_RUNTIME_HOST_MEMORY_ESCAPE
  );
  assert.ok(escapeFinding, 'Expected AI_RUNTIME_HOST_MEMORY_ESCAPE finding');
  assert.strictEqual(escapeFinding.ruleId, 'C-SEC-039');
  assert.strictEqual(escapeFinding.severity, 'CRITICAL');
});

test('ModelSandboxAuditor - detects unrestricted system call in AI kernel context', () => {
  const code = fs.readFileSync(VULN_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new ModelSandboxAuditor();
  const result = auditor.auditModelSandboxAst(ast, VULN_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  const syscallFinding = result.findings.find(
    (f) => f.findingType === AiSandboxFindingType.AI_UNRESTRICTED_KERNEL_SYSCALL_ESCAPE
  );
  assert.ok(syscallFinding, 'Expected AI_UNRESTRICTED_KERNEL_SYSCALL_ESCAPE finding');
  assert.strictEqual(syscallFinding.ruleId, 'C-SEC-039');
  assert.strictEqual(syscallFinding.severity, 'CRITICAL');
});

test('ModelSandboxAuditor - verifies safe AI sandbox fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new ModelSandboxAuditor();
  const result = auditor.auditModelSandboxAst(ast, SAFE_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe sandbox fixture must have 0 findings');
  assert.strictEqual(result.summary.totalSandboxViolations, 0);
});

test('NeuralSafetyEngine - coordinates audit and synthesizes compilable C remediation stubs', () => {
  const engine = new NeuralSafetyEngine();
  const code = fs.readFileSync(VULN_TENSOR_FIXTURE, 'utf8');
  const ast = parse(code);
  const result = engine.auditAll(ast, VULN_TENSOR_FIXTURE, { source: code, lines: code.split('\n') });

  assert.ok(result.findings.length > 0);
  assert.strictEqual(result.summary.totalViolations, result.findings.length);

  const allocStub = engine.synthesizeCheckedTensorAlloc('c11');
  assert.match(allocStub, /ai_checked_tensor_alloc_4d/);
  assert.match(allocStub, /__builtin_mul_overflow/);

  const sandboxStub = engine.synthesizeSandboxedKernelGuard();
  assert.match(sandboxStub, /ai_sandbox_validate_host_ptr/);
  assert.match(sandboxStub, /ai_safe_dequant_lookup/);
});

test('Audit - programmatic API populates summary.neural metrics', async () => {
  const result = await audit(path.dirname(VULN_TENSOR_FIXTURE), {
    neural: true,
    sastOnly: true,
  });

  assert.ok(result.summary.neural, 'Expected summary.neural to exist');
  assert.ok(result.summary.neural.totalNeuralAiViolations > 0);
  assert.ok(result.summary.neural.tensorDimViolations > 0);
});

test('LSP Hover - provides remediation guidance for C-SEC-038 and C-SEC-039', () => {
  const hover38 = formatHoverMarkdown({
    ruleId: 'C-SEC-038',
    title: 'Neural Weight Tensor Dimension Integer Overflow',
    cwe: 'CWE-190',
    cvss: { score: 8.8, severity: 'HIGH' },
    message: 'Tensor allocation multiplies dimension factors without overflow validation.',
  });
  assert.match(hover38, /C-SEC-038/);
  assert.match(hover38, /__builtin_mul_overflow/);

  const hover39 = formatHoverMarkdown({
    ruleId: 'C-SEC-039',
    title: 'Unsanitized AI Execution Runtime Sandbox Escape',
    cwe: 'CWE-862',
    cvss: { score: 9.3, severity: 'CRITICAL' },
    message: 'Custom AI operator executes unrestricted system call.',
  });
  assert.match(hover39, /C-SEC-039/);
  assert.match(hover39, /ai_sandbox_validate_host_ptr/);
});

test('LSP Code Actions - provides QuickFix for C-SEC-038 and C-SEC-039', () => {
  const diag38 = {
    code: 'C-SEC-038',
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 40 } },
    message: 'Tensor dimension overflow',
  };
  const actions38 = generateCodeActions('file:///model.c', 'void *p = malloc(b * c * h * w);', diag38.range, {
    diagnostics: [diag38],
  });
  assert.ok(actions38.length > 0);
  assert.match(actions38[0].title, /__builtin_mul_overflow checked tensor dimension guard/);

  const diag39 = {
    code: 'C-SEC-039',
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 40 } },
    message: 'AI sandbox escape',
  };
  const actions39 = generateCodeActions('file:///kernel.c', 'memcpy(tensor->data, src, len);', diag39.range, {
    diagnostics: [diag39],
  });
  assert.ok(actions39.length > 0);
  assert.match(actions39[0].title, /runtime sandbox memory arena bounds check/);
});

// Test Suite: Autonomous Neural Kernel Formal Synthesis & Verified Tensor Execution Sandbox (M25)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  NeuralKernelFindingType,
  NeuralKernelAuditor,
  TensorNonInterferenceFindingType,
  TensorSandboxAuditor,
  NeuralSafetyEngine,
  runNeuralSafetyAudit,
} from '../src/neural/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_KERNEL_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_052_neural_kernel_bounds.c');
const SAFE_KERNEL_FIXTURE = path.resolve('fixtures/safe/c_sec_052_neural_kernel_bounds.c');
const VULN_SANDBOX_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_053_tensor_non_interference.c');
const SAFE_SANDBOX_FIXTURE = path.resolve('fixtures/safe/c_sec_053_tensor_non_interference.c');

test('NeuralKernelAuditor - detects unbounded loop stride in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_KERNEL_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new NeuralKernelAuditor();
  const result = auditor.auditNeuralKernelAst(ast, VULN_KERNEL_FIXTURE, { source: code, lines: code.split('\n') });

  const strideFinding = result.findings.find(
    (f) => f.findingType === NeuralKernelFindingType.NEURAL_KERNEL_UNBOUNDED_STRIDE
  );
  assert.ok(strideFinding, 'Expected NEURAL_KERNEL_UNBOUNDED_STRIDE finding');
  assert.strictEqual(strideFinding.ruleId, 'C-SEC-052');
  assert.strictEqual(strideFinding.severity, 'HIGH');
  assert.match(strideFinding.message, /lacking compile-time bounded assertion/);
});

test('NeuralKernelAuditor - detects unproven multidimensional flat buffer indexing in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_KERNEL_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new NeuralKernelAuditor();
  const result = auditor.auditNeuralKernelAst(ast, VULN_KERNEL_FIXTURE, { source: code, lines: code.split('\n') });

  const indexFinding = result.findings.find(
    (f) => f.findingType === NeuralKernelFindingType.NEURAL_KERNEL_UNPROVEN_INDEX
  );
  assert.ok(indexFinding, 'Expected NEURAL_KERNEL_UNPROVEN_INDEX finding');
  assert.strictEqual(indexFinding.ruleId, 'C-SEC-052');
  assert.strictEqual(indexFinding.severity, 'HIGH');
  assert.match(indexFinding.message, /without formal SMT-proven capacity check/);
});

test('NeuralKernelAuditor - detects reduction dimension loop invariant omission in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_KERNEL_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new NeuralKernelAuditor();
  const result = auditor.auditNeuralKernelAst(ast, VULN_KERNEL_FIXTURE, { source: code, lines: code.split('\n') });

  const reduceFinding = result.findings.find(
    (f) => f.findingType === NeuralKernelFindingType.NEURAL_KERNEL_REDUCTION_OVERFLOW
  );
  assert.ok(reduceFinding, 'Expected NEURAL_KERNEL_REDUCTION_OVERFLOW finding');
  assert.strictEqual(reduceFinding.ruleId, 'C-SEC-052');
  assert.strictEqual(reduceFinding.severity, 'MEDIUM');
  assert.match(reduceFinding.message, /lacks invariant bound assertions/);
});

test('NeuralKernelAuditor - verifies safe tensor kernel fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_KERNEL_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new NeuralKernelAuditor();
  const result = auditor.auditNeuralKernelAst(ast, SAFE_KERNEL_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe tensor kernel fixture must have zero findings');
  assert.strictEqual(result.summary.totalKernelViolations, 0);
});

test('TensorSandboxAuditor - detects shared mutable static workspace in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorSandboxAuditor();
  const result = auditor.auditTensorSandboxAst(ast, VULN_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  const workspaceFinding = result.findings.find(
    (f) => f.findingType === TensorNonInterferenceFindingType.TENSOR_SHARED_WORKSPACE_CONTAMINATION
  );
  assert.ok(workspaceFinding, 'Expected TENSOR_SHARED_WORKSPACE_CONTAMINATION finding');
  assert.strictEqual(workspaceFinding.ruleId, 'C-SEC-053');
  assert.strictEqual(workspaceFinding.severity, 'HIGH');
  assert.match(workspaceFinding.message, /Shared static mutable tensor scratchpad buffer/);
});

test('TensorSandboxAuditor - detects pointer aliasing between tensor arguments in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorSandboxAuditor();
  const result = auditor.auditTensorSandboxAst(ast, VULN_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  const aliasFinding = result.findings.find(
    (f) => f.findingType === TensorNonInterferenceFindingType.TENSOR_NON_INTERFERENCE_POINTER_ALIAS
  );
  assert.ok(aliasFinding, 'Expected TENSOR_NON_INTERFERENCE_POINTER_ALIAS finding');
  assert.strictEqual(aliasFinding.ruleId, 'C-SEC-053');
  assert.strictEqual(aliasFinding.severity, 'HIGH');
  assert.match(aliasFinding.message, /without C99\/C11 'restrict' qualifiers or runtime disjointness/);
});

test('TensorSandboxAuditor - detects sensitive weight branching timing side-channel in vulnerable fixture', () => {
  const code = fs.readFileSync(VULN_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorSandboxAuditor();
  const result = auditor.auditTensorSandboxAst(ast, VULN_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  const leakFinding = result.findings.find(
    (f) => f.findingType === TensorNonInterferenceFindingType.TENSOR_SANDBOX_SIDE_CHANNEL_LEAK
  );
  assert.ok(leakFinding, 'Expected TENSOR_SANDBOX_SIDE_CHANNEL_LEAK finding');
  assert.strictEqual(leakFinding.ruleId, 'C-SEC-053');
  assert.strictEqual(leakFinding.severity, 'MEDIUM');
  assert.match(leakFinding.message, /branches directly on sensitive model weight/);
});

test('TensorSandboxAuditor - verifies safe tensor non-interference fixture has zero findings', () => {
  const code = fs.readFileSync(SAFE_SANDBOX_FIXTURE, 'utf8');
  const ast = parse(code);
  const auditor = new TensorSandboxAuditor();
  const result = auditor.auditTensorSandboxAst(ast, SAFE_SANDBOX_FIXTURE, { source: code, lines: code.split('\n') });

  assert.strictEqual(result.findings.length, 0, 'Safe tensor non-interference fixture must have zero findings');
  assert.strictEqual(result.summary.totalNonInterferenceViolations, 0);
});

test('NeuralSafetyEngine - coordinates audit and synthesizes compilable remediation helpers', () => {
  const engine = new NeuralSafetyEngine();
  const gemmC = engine.synthesizeVerifiedTensorOp('matmul');
  assert.match(gemmC, /verified_gemm_kernel/);
  assert.match(gemmC, /MAX_MATRIX_DIM/);
  assert.match(gemmC, /c_capacity/);

  const convC = engine.synthesizeVerifiedTensorOp('conv2d');
  assert.match(convC, /verified_conv2d_kernel/);
  assert.match(convC, /MAX_CONV_STRIDE/);

  const sandboxedC = engine.synthesizeSandboxedTensorKernel();
  assert.match(sandboxedC, /sandboxed_tensor_forward_kernel/);
  assert.match(sandboxedC, /ai_tensors_are_disjoint/);
  assert.match(sandboxedC, /ai_tenant_arena_scrub/);
});

test('Audit - CLI & API populates Neural Kernel & Tensor Sandbox findings', async () => {
  const result = await audit(VULN_KERNEL_FIXTURE, {
    sastOnly: true,
    neural: true,
    neuralKernel: true,
  });

  assert.ok(result.allFindings.length >= 1, 'Expected findings in vulnerable kernel fixture');
  const r52Findings = result.allFindings.filter((f) => f.ruleId === 'C-SEC-052');
  assert.ok(r52Findings.length >= 1, 'Expected at least 1 C-SEC-052 finding');
});

test('LSP Hover - provides remediation guidance for C-SEC-052 and C-SEC-053', () => {
  const hover52 = formatHoverMarkdown({
    ruleId: 'C-SEC-052',
    title: 'Neural Kernel Formal Bound Invariant Violation & Unbounded Stride Hazard',
    cwe: 'CWE-129',
    owasp: 'A08:2026 - Software and Data Integrity Failures',
    cvss: { score: 8.6, severity: 'HIGH' },
    message: 'Test kernel bounds finding message',
  });
  assert.match(hover52, /C-SEC-052/);
  assert.match(hover52, /compile-time bounded loop strides/);

  const hover53 = formatHoverMarkdown({
    ruleId: 'C-SEC-053',
    title: 'Tensor Execution Non-Interference Failure & Workspace Aliasing Defect',
    cwe: 'CWE-862',
    owasp: 'A01:2026 - Broken Access Control',
    cvss: { score: 8.9, severity: 'HIGH' },
    message: 'Test non-interference finding message',
  });
  assert.match(hover53, /C-SEC-053/);
  assert.match(hover53, /restrict/);
  assert.match(hover53, /ai_tensors_are_disjoint/);
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-052 and C-SEC-053', () => {
  const uri = 'file:///workspace/test_kernel.c';
  const text = 'for (int h = 0; h < height; h += stride) {';
  const actions52 = generateCodeActions(
    uri,
    text,
    { start: { line: 0, character: 0 }, end: { line: 0, character: text.length } },
    {
      diagnostics: [
        {
          ruleId: 'C-SEC-052',
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: text.length } },
        },
      ],
    }
  );
  assert.ok(actions52.length > 0, 'Expected QuickFix for C-SEC-052');
  assert.match(actions52[0].title, /stride assertion/i);

  const actions53 = generateCodeActions(
    uri,
    text,
    { start: { line: 0, character: 0 }, end: { line: 0, character: text.length } },
    {
      diagnostics: [
        {
          ruleId: 'C-SEC-053',
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: text.length } },
        },
      ],
    }
  );
  assert.ok(actions53.length > 0, 'Expected QuickFix for C-SEC-053');
  assert.match(actions53[0].title, /non-interference/i);
});

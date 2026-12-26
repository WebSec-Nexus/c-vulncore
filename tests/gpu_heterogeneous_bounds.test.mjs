import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  GpuBoundsAuditor,
  GpuBoundsFindingType,
  SubgroupLeakAuditor,
  SubgroupLeakFindingType,
  GpuSafetyEngine,
  GpuFrameworkType,
} from '../src/gpu/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';
import { audit } from '../src/index.mjs';

const vulnBoundsFixturePath = path.resolve('fixtures/vulnerable/c_sec_042_gpu_shared_bounds.cu');
const safeBoundsFixturePath = path.resolve('fixtures/safe/c_sec_042_gpu_shared_bounds.cu');
const vulnSubgroupFixturePath = path.resolve('fixtures/vulnerable/c_sec_043_subgroup_leak.cu');
const safeSubgroupFixturePath = path.resolve('fixtures/safe/c_sec_043_subgroup_leak.cu');

test('GpuBoundsAuditor - detects shared memory bounds overflow without workgroup guards', () => {
  const auditor = new GpuBoundsAuditor();
  const code = fs.readFileSync(vulnBoundsFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditGpuBoundsAst(ast, vulnBoundsFixturePath, { source: code });

  assert.ok(result.summary.gpuAudited);
  assert.ok(result.summary.sharedBoundsOverflows > 0);
  const overflow = result.findings.find(
    (f) => f.type === GpuBoundsFindingType.GPU_SHARED_BOUNDS_OVERFLOW
  );
  assert.ok(overflow);
  assert.equal(overflow.ruleId, 'C-SEC-042');
  assert.equal(overflow.severity, 'HIGH');
  assert.equal(overflow.arrayName, 's_cache');
});

test('GpuBoundsAuditor - detects unsynchronized shared memory race hazard', () => {
  const auditor = new GpuBoundsAuditor();
  const code = fs.readFileSync(vulnBoundsFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditGpuBoundsAst(ast, vulnBoundsFixturePath, { source: code });

  assert.ok(result.summary.unsynchronizedSharedHazards > 0);
  const hazard = result.findings.find(
    (f) => f.type === GpuBoundsFindingType.GPU_UNSYNCHRONIZED_SHARED_HAZARD
  );
  assert.ok(hazard);
  assert.equal(hazard.ruleId, 'C-SEC-042');
  assert.ok(hazard.remediation.includes('__syncthreads'));
});

test('GpuBoundsAuditor - detects 32-way shared memory bank conflict hazard', () => {
  const auditor = new GpuBoundsAuditor();
  const code = fs.readFileSync(vulnBoundsFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditGpuBoundsAst(ast, vulnBoundsFixturePath, { source: code });

  assert.ok(result.summary.bankConflictHazards > 0);
  const bank = result.findings.find(
    (f) => f.type === GpuBoundsFindingType.GPU_SHARED_BANK_CONFLICT_HAZARD
  );
  assert.ok(bank);
  assert.equal(bank.ruleId, 'C-SEC-042');
});

test('GpuBoundsAuditor - verifies safe shared memory fixture has zero findings', () => {
  const auditor = new GpuBoundsAuditor();
  const code = fs.readFileSync(safeBoundsFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditGpuBoundsAst(ast, safeBoundsFixturePath, { source: code });

  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.totalGpuBoundsViolations, 0);
});

test('SubgroupLeakAuditor - detects uninitialized cooperative matrix fragment remnants', () => {
  const auditor = new SubgroupLeakAuditor();
  const code = fs.readFileSync(vulnSubgroupFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditSubgroupLeakAst(ast, vulnSubgroupFixturePath, { source: code });

  assert.ok(result.summary.subgroupAudited);
  assert.ok(result.summary.uninitializedRemnants > 0);
  const remnant = result.findings.find(
    (f) => f.type === SubgroupLeakFindingType.SUBGROUP_UNINITIALIZED_REMNANT
  );
  assert.ok(remnant);
  assert.equal(remnant.ruleId, 'C-SEC-043');
  assert.equal(remnant.fragmentName, 'fragA');
});

test('SubgroupLeakAuditor - detects warp shuffle cross-thread register leaks', () => {
  const auditor = new SubgroupLeakAuditor();
  const code = fs.readFileSync(vulnSubgroupFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditSubgroupLeakAst(ast, vulnSubgroupFixturePath, { source: code });

  assert.ok(result.summary.crossThreadLeaks > 0);
  const shuffleLeak = result.findings.find(
    (f) => f.type === SubgroupLeakFindingType.SUBGROUP_CROSS_THREAD_LEAK
  );
  assert.ok(shuffleLeak);
  assert.equal(shuffleLeak.ruleId, 'C-SEC-043');
});

test('SubgroupLeakAuditor - detects sensitive GPU device buffer deallocated without zeroization', () => {
  const auditor = new SubgroupLeakAuditor();
  const code = fs.readFileSync(vulnSubgroupFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditSubgroupLeakAst(ast, vulnSubgroupFixturePath, { source: code });

  assert.ok(result.summary.deviceBufferNonZeroized > 0);
  const nonZero = result.findings.find(
    (f) => f.type === SubgroupLeakFindingType.GPU_DEVICE_BUFFER_NON_ZEROIZED
  );
  assert.ok(nonZero);
  assert.equal(nonZero.ruleId, 'C-SEC-043');
  assert.equal(nonZero.bufferName, 'd_key');
});

test('SubgroupLeakAuditor - verifies safe subgroup fixture has zero findings', () => {
  const auditor = new SubgroupLeakAuditor();
  const code = fs.readFileSync(safeSubgroupFixturePath, 'utf8');
  const ast = parse(code);
  const result = auditor.auditSubgroupLeakAst(ast, safeSubgroupFixturePath, { source: code });

  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.totalSubgroupLeaks, 0);
});

test('GpuSafetyEngine - coordinates full audit, computes GRS, and classifies framework', () => {
  const engine = new GpuSafetyEngine();
  const code = fs.readFileSync(vulnBoundsFixturePath, 'utf8');
  const ast = parse(code);
  const result = engine.auditGpu(ast, vulnBoundsFixturePath, { source: code });

  assert.equal(result.framework, GpuFrameworkType.CUDA);
  assert.ok(result.summary.gpuRiskScore > 0);
  assert.ok(result.findings.length > 0);
});

test('GpuSafetyEngine - synthesizes compilable C/CUDA guards, barriers, and zeroizers', () => {
  const engine = new GpuSafetyEngine();
  const guard = engine.synthesizeGuardedSharedAccess('s_data', 'threadIdx.x', 64);
  assert.ok(guard.includes('if (threadIdx.x < 64)'));

  const cudaBarrier = engine.synthesizeSynchronizedBarrier(GpuFrameworkType.CUDA);
  assert.equal(cudaBarrier, '__syncthreads();');

  const clBarrier = engine.synthesizeSynchronizedBarrier(GpuFrameworkType.OPENCL);
  assert.equal(clBarrier, 'barrier(CLK_LOCAL_MEM_FENCE);');

  const zeroize = engine.synthesizeDeviceZeroize('d_secret', 64);
  assert.ok(zeroize.includes('cudaMemset(d_secret, 0, 64);'));
});

test('LSP Hover - provides remediation guidance for C-SEC-042 and C-SEC-043', () => {
  const md42 = formatHoverMarkdown({
    ruleId: 'C-SEC-042',
    title: 'GPU Shared Memory Workgroup Bounds Violation & Race Hazard',
    cwe: 'CWE-125',
    severity: 'HIGH',
    cvss: { score: 8.6, vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
    message: 'Shared memory bounds overflow',
  });
  assert.ok(md42.includes('__syncthreads'));
  assert.ok(md42.includes('C-SEC-042'));

  const md43 = formatHoverMarkdown({
    ruleId: 'C-SEC-043',
    title: 'Heterogeneous Compute Subgroup Data Remnant Leak',
    cwe: 'CWE-200',
    severity: 'HIGH',
    cvss: { score: 7.9, vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' },
    message: 'Cooperative matrix fragment remnant',
  });
  assert.ok(md43.includes('wmma::fill_fragment'));
  assert.ok(md43.includes('C-SEC-043'));
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-042 and C-SEC-043', () => {
  const docUri = 'file:///test.cu';
  const docText42 = '    s_cache[threadIdx.x] = input[threadIdx.x];\n';
  const diag42 = {
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 40 } },
    message: 'Shared bounds violation',
    code: 'C-SEC-042',
  };
  const actions42 = generateCodeActions(docUri, docText42, diag42.range, { diagnostics: [diag42] });
  assert.ok(actions42.length > 0);
  assert.ok(actions42[0].title.includes('QuickFix'));
  assert.ok(actions42[0].edit.changes[docUri][0].newText.includes('__syncthreads'));

  const docText43 = '    wmma::mma_sync(c, fragA, b, c);\n';
  const diag43 = {
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 30 } },
    message: 'Subgroup remnant',
    code: 'C-SEC-043',
  };
  const actions43 = generateCodeActions(docUri, docText43, diag43.range, { diagnostics: [diag43] });
  assert.ok(actions43.length > 0);
  assert.ok(actions43[0].title.includes('QuickFix'));
  assert.ok(actions43[0].edit.changes[docUri][0].newText.includes('fill_fragment'));
});

test('Audit API & CLI - populates gpu summary metrics on vulnerable scan', async () => {
  const result = await audit(vulnBoundsFixturePath, {
    gpu: true,
  });

  assert.ok(result.allFindings.length > 0);
  assert.ok(result.summary.gpu);
  assert.ok(result.summary.gpu.totalGpuViolations > 0);
  assert.ok(result.summary.gpu.sharedBoundsOverflows > 0);
  assert.equal(result.summary.gpu.detectedFramework, GpuFrameworkType.CUDA);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  EbpfLsmAuditor,
  EbpfLsmFindingType,
  KernelCredAuditor,
  KernelCredFindingType,
  EbpfSafetyEngine,
} from '../src/ebpf/index.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const vulnLsmPath = path.resolve('fixtures/vulnerable/c_sec_046_ebpf_lsm_bypass.c');
const safeLsmPath = path.resolve('fixtures/safe/c_sec_046_ebpf_lsm_bypass.c');
const vulnCredPath = path.resolve('fixtures/vulnerable/c_sec_047_kernel_cred_race.c');
const safeCredPath = path.resolve('fixtures/safe/c_sec_047_kernel_cred_race.c');

test('EbpfLsmAuditor - detects leaf dentry path traversal bypass in vulnerable fixture', () => {
  const source = fs.readFileSync(vulnLsmPath, 'utf8');
  const ast = parse(source);
  const auditor = new EbpfLsmAuditor();
  const res = auditor.auditLsmAst(ast, vulnLsmPath, { source });

  const leafFindings = res.findings.filter(
    (f) => f.findingType === EbpfLsmFindingType.LSM_UNCHECKED_PATH_TRAVERSAL
  );
  assert.ok(leafFindings.length > 0, 'Should detect leaf dentry path traversal bypass');
  assert.equal(leafFindings[0].ruleId, 'C-SEC-046');
  assert.equal(leafFindings[0].severity, 'HIGH');
});

test('EbpfLsmAuditor - detects positive errno return code (EPERM) in vulnerable fixture', () => {
  const source = fs.readFileSync(vulnLsmPath, 'utf8');
  const ast = parse(source);
  const auditor = new EbpfLsmAuditor();
  const res = auditor.auditLsmAst(ast, vulnLsmPath, { source });

  const retFindings = res.findings.filter(
    (f) => f.findingType === EbpfLsmFindingType.LSM_UNSANITIZED_RETURN_CODE
  );
  assert.ok(retFindings.length > 0, 'Should detect unsanitized positive errno return code');
  assert.equal(retFindings[0].returnedValue, 'EPERM');
});

test('EbpfLsmAuditor - detects sleepable helper in non-sleepable LSM hook', () => {
  const source = fs.readFileSync(vulnLsmPath, 'utf8');
  const ast = parse(source);
  const auditor = new EbpfLsmAuditor();
  const res = auditor.auditLsmAst(ast, vulnLsmPath, { source });

  const sleepFindings = res.findings.filter(
    (f) => f.findingType === EbpfLsmFindingType.LSM_SLEEPABLE_CONTEXT_VIOLATION
  );
  assert.ok(sleepFindings.length > 0, 'Should detect sleepable helper in non-sleepable LSM hook');
  assert.equal(sleepFindings[0].helper, 'bpf_d_path');
});

test('EbpfLsmAuditor - verifies safe eBPF LSM fixture has zero findings', () => {
  const source = fs.readFileSync(safeLsmPath, 'utf8');
  const ast = parse(source);
  const auditor = new EbpfLsmAuditor();
  const res = auditor.auditLsmAst(ast, safeLsmPath, { source });

  assert.equal(res.findings.length, 0, 'Safe LSM fixture must have 0 findings');
  assert.equal(res.summary.lsmSecurityScore, 100);
});

test('KernelCredAuditor - detects direct struct cred mutation without RCU in vulnerable fixture', () => {
  const source = fs.readFileSync(vulnCredPath, 'utf8');
  const ast = parse(source);
  const auditor = new KernelCredAuditor();
  const res = auditor.auditCredAst(ast, vulnCredPath, { source });

  const directMutation = res.findings.filter(
    (f) => f.findingType === KernelCredFindingType.CRED_DIRECT_MUTATION_WITHOUT_RCU
  );
  assert.ok(directMutation.length > 0, 'Should detect direct struct cred modification');
  assert.equal(directMutation[0].ruleId, 'C-SEC-047');
});

test('KernelCredAuditor - detects unsafe capability override without init_user_ns check', () => {
  const source = fs.readFileSync(vulnCredPath, 'utf8');
  const ast = parse(source);
  const auditor = new KernelCredAuditor();
  const res = auditor.auditCredAst(ast, vulnCredPath, { source });

  const capOverride = res.findings.filter(
    (f) => f.findingType === KernelCredFindingType.CRED_UNSAFE_CAPABILITY_OVERRIDE
  );
  assert.ok(capOverride.length > 0, 'Should detect capability override without init_user_ns check');
  assert.equal(capOverride[0].ruleId, 'C-SEC-047');
});

test('KernelCredAuditor - verifies safe kernel cred fixture has zero findings', () => {
  const source = fs.readFileSync(safeCredPath, 'utf8');
  const ast = parse(source);
  const auditor = new KernelCredAuditor();
  const res = auditor.auditCredAst(ast, safeCredPath, { source });

  assert.equal(res.findings.length, 0, 'Safe cred fixture must have 0 findings');
  assert.equal(res.summary.credentialRiskScore, 0);
});

test('EbpfSafetyEngine - coordinates audit and synthesizes compilable remediation helpers', () => {
  const engine = new EbpfSafetyEngine();
  const hookSnippet = engine.synthesizeSecureLsmHook('file_open', '/etc/shadow');
  assert.ok(hookSnippet.includes('SEC("lsm.s/file_open")'));
  assert.ok(hookSnippet.includes('bpf_d_path'));
  assert.ok(hookSnippet.includes('return -EPERM;'));

  const credSnippet = engine.synthesizeKernelCredUpdate(0, 0);
  assert.ok(credSnippet.includes('prepare_creds()'));
  assert.ok(credSnippet.includes('commit_creds(new_cred)'));

  const scopedCapSnippet = engine.synthesizeScopedLsmCapable();
  assert.ok(scopedCapSnippet.includes('&init_user_ns'));
});

test('RuleManager - audits both vulnerable eBPF LSM and Kernel Credential files with full rule detection', () => {
  const manager = new RuleManager();
  const lsmFindings = manager.auditFile(vulnLsmPath);
  assert.ok(lsmFindings.some((f) => f.ruleId === 'C-SEC-046'), 'Must detect C-SEC-046');

  const credFindings = manager.auditFile(vulnCredPath);
  assert.ok(credFindings.some((f) => f.ruleId === 'C-SEC-047'), 'Must detect C-SEC-047');
});

test('LSP Hover - provides remediation guidance for C-SEC-046 and C-SEC-047', () => {
  const hover46 = formatHoverMarkdown({
    ruleId: 'C-SEC-046',
    title: 'eBPF LSM Security Hook Bypass',
    cwe: 'CWE-862',
    owasp: 'A01:2026',
    severity: 'HIGH',
    cvss: { score: 8.7, severity: 'HIGH', vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N' },
  });
  assert.ok(hover46.includes('C-SEC-046'));
  assert.ok(hover46.includes('bpf_d_path'));

  const hover47 = formatHoverMarkdown({
    ruleId: 'C-SEC-047',
    title: 'Kernel Credential Mutation Race Hazard',
    cwe: 'CWE-362',
    owasp: 'A04:2026',
    severity: 'HIGH',
    cvss: { score: 8.8, severity: 'HIGH', vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H' },
  });
  assert.ok(hover47.includes('C-SEC-047'));
  assert.ok(hover47.includes('prepare_creds'));
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-046 and C-SEC-047', () => {
  const actions46 = generateCodeActions('file:///tmp/test.c', 'return EPERM;\n', {
    start: { line: 0, character: 0 },
    end: { line: 0, character: 13 },
  }, {
    diagnostics: [
      {
        code: 'C-SEC-046',
        message: 'eBPF LSM Security Hook Bypass: Unsanitized Return Code',
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 13 } },
      },
    ],
  });
  assert.ok(actions46.some((a) => a.title.includes('QuickFix')));

  const actions47 = generateCodeActions('file:///tmp/test.c', 'task->cred->uid.val = 0;\n', {
    start: { line: 0, character: 0 },
    end: { line: 0, character: 24 },
  }, {
    diagnostics: [
      {
        code: 'C-SEC-047',
        message: 'Kernel Credential Mutation Race Hazard',
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 24 } },
      },
    ],
  });
  assert.ok(actions47.some((a) => a.title.includes('QuickFix')));
});

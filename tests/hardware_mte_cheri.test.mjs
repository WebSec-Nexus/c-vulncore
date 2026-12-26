import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import {
  MteAuditor,
  MteFindingType,
  CheriAuditor,
  CheriFindingType,
  HardwareSafetyEngine,
  HardwareArchType,
  auditSourceCode,
  audit,
} from '../src/index.mjs';
import { parse } from '../src/core/c_ast_parser.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

test('MteAuditor - detects uncommitted tag dereference and granule misalignment', () => {
  const code = `
    #include <stdlib.h>
    #include <arm_mte.h>
    void test_mte(void) {
        char *raw = (char *)malloc(32);
        char *tagged = (char *)__arm_mte_create_random_tag(raw, 0);
        *tagged = 'A';
    }
  `;
  const ast = parse(code);
  const auditor = new MteAuditor();
  const res = auditor.auditMteAst(ast, 'test.c', { source: code });

  assert.ok(res.findings.length >= 2, `Expected at least 2 findings, got ${res.findings.length}`);
  const misaligned = res.findings.find((f) => f.mteViolationType === MteFindingType.GRANULE_MISALIGNMENT);
  assert.ok(misaligned, 'Expected granule misalignment finding');

  const missingCommit = res.findings.find((f) => f.mteViolationType === MteFindingType.MISSING_SET_TAG);
  assert.ok(missingCommit, 'Expected missing set tag finding');
});

test('MteAuditor - recognizes safe aligned allocation with __arm_mte_set_tag', () => {
  const code = `
    #include <stdlib.h>
    #include <arm_mte.h>
    #include <sys/prctl.h>
    int main(void) {
        prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC, 0, 0, 0);
        char *raw = (char *)aligned_alloc(16, 64);
        char *tagged = (char *)__arm_mte_create_random_tag(raw, 0);
        __arm_mte_set_tag(tagged);
        *tagged = 'B';
        return 0;
    }
  `;
  const ast = parse(code);
  const auditor = new MteAuditor();
  const res = auditor.auditMteAst(ast, 'safe.c', { source: code });
  assert.equal(res.findings.length, 0, `Expected 0 findings for safe MTE, got ${JSON.stringify(res.findings)}`);
});

test('CheriAuditor - detects provenance loss and monotonicity bounds expansion', () => {
  const code = `
    #include <cheri/cheri.h>
    void test_cheri(void) {
        char buf[64];
        char * __capability cap = (char * __capability)buf;
        cap = cheri_bounds_set(cap, 64);
        char * __capability expanded = cheri_bounds_set(cap, 128);
        uintptr_t int_addr = (uintptr_t)cap;
        char * __capability stripped = (char * __capability)int_addr;
        *stripped = 'Z';
    }
  `;
  const ast = parse(code);
  const auditor = new CheriAuditor();
  const res = auditor.auditCheriAst(ast, 'cheri_test.c', { source: code });

  assert.ok(res.findings.length >= 2, `Expected at least 2 findings, got ${res.findings.length}`);
  const monotonicity = res.findings.find((f) => f.cheriViolationType === CheriFindingType.BOUNDS_VIOLATION);
  assert.ok(monotonicity, 'Expected monotonicity bounds violation finding');

  const provenance = res.findings.find((f) => f.cheriViolationType === CheriFindingType.PROVENANCE_TAG_STRIPPED);
  assert.ok(provenance, 'Expected provenance tag stripped finding');
});

test('CheriAuditor - detects store violation on read-only capability', () => {
  const code = `
    #include <cheri/cheri.h>
    void test_ro(void) {
        char buf[32];
        char * __capability cap = (char * __capability)buf;
        char * __capability ro_cap = cheri_perms_and(cap, CHERI_PERM_LOAD);
        *ro_cap = 'W';
    }
  `;
  const ast = parse(code);
  const auditor = new CheriAuditor();
  const res = auditor.auditCheriAst(ast, 'cheri_ro.c', { source: code });

  const permViolation = res.findings.find((f) => f.cheriViolationType === CheriFindingType.PERMISSION_VIOLATION);
  assert.ok(permViolation, 'Expected permission violation finding on read-only store');
});

test('HardwareSafetyEngine - correctly classifies architectural profiles and coordinates audits', () => {
  const engine = new HardwareSafetyEngine();

  const mteCode = 'void foo() { __arm_mte_create_random_tag(p, 0); }';
  assert.equal(engine.detectHardwareArch(mteCode), HardwareArchType.ARM_MTE);

  const cheriCode = 'void bar() { char * __capability c = 0; }';
  assert.equal(engine.detectHardwareArch(cheriCode), HardwareArchType.CHERI);

  const hybridCode = 'void baz() { __arm_mte_create_random_tag(p, 0); void * __capability c = 0; }';
  assert.equal(engine.detectHardwareArch(hybridCode), HardwareArchType.HYBRID);

  const genericCode = 'void qux() { int x = 10; }';
  assert.equal(engine.detectHardwareArch(genericCode), HardwareArchType.GENERIC);
});

test('Audit - aggregates hardware safety metrics into result summary', async () => {
  const vulnFixture = path.resolve('fixtures/vulnerable/c_sec_021_mte_tag_violation.c');
  const res = await audit(vulnFixture, { hardware: true });

  assert.ok(res.summary.hardwareSafety, 'Expected hardwareSafety in audit summary');
  assert.ok(res.summary.hardwareSafety.mteViolations > 0, 'Expected positive mteViolations count');
  assert.ok(res.summary.hardwareSafety.totalHardwareViolations > 0, 'Expected positive totalHardwareViolations');
});

test('LSP Hover & Code Actions - provides hardware architecture documentation and QuickFix', () => {
  const finding = {
    ruleId: 'C-SEC-021',
    title: 'MTE Granule Misalignment',
    cwe: 'CWE-119',
    severity: 'HIGH',
    mteViolationType: 'MTE_GRANULE_MISALIGNMENT',
    message: 'Pointer allocated via malloc() without 16-byte alignment',
  };

  const hoverMd = formatHoverMarkdown(finding);
  assert.ok(hoverMd.includes('ARMv8.5-A MTE'), 'Expected ARMv8.5-A MTE in hover markdown');

  const docUri = 'file:///test.c';
  const docText = 'char *raw = (char *)malloc(64);';
  const actions = generateCodeActions(docUri, docText, null, {
    diagnostics: [
      {
        code: 'C-SEC-021',
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 30 } },
      },
    ],
  });

  assert.ok(actions.length > 0, 'Expected at least 1 QuickFix action');
  assert.ok(actions[0].title.includes('aligned_alloc(16'), 'Expected aligned_alloc QuickFix');
});

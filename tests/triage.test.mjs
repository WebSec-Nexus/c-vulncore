// Unit & Integration Test Suite for AI-Assisted Exploitability & Triaging Engine
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import {
  parse,
  CallGraph,
  buildCallGraphFromAST,
  ExploitabilityEngine,
  predictExploitability,
  triageFindings,
  audit,
  formatSarifReport,
  formatConsoleReport,
  formatMarkdownReport,
} from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';

const cliPath = path.resolve('bin/c-vulncore.mjs');

test('CallGraph - builds nodes and caller/callee edges from C AST', () => {
  const code = `
    void leaf_worker(char *data) {
        /* work */
    }

    void process_input(char *buf) {
        leaf_worker(buf);
    }

    int main(int argc, char **argv) {
        process_input(argv[1]);
        return 0;
    }
  `;

  const ast = parse(code);
  const cg = buildCallGraphFromAST(ast, 'main.c', code);

  assert.equal(cg.nodes.size, 3);
  assert.ok(cg.nodes.has('main'));
  assert.ok(cg.nodes.has('process_input'));
  assert.ok(cg.nodes.has('leaf_worker'));

  const mainNode = cg.getNode('main');
  assert.equal(mainNode.isEntryPoint, true);
  assert.equal(mainNode.entryPointType, 'MAIN');
  assert.equal(mainNode.callees.length, 1);
  assert.equal(mainNode.callees[0].callee, 'process_input');

  const leafNode = cg.getNode('leaf_worker');
  assert.equal(leafNode.callers.length, 1);
  assert.equal(leafNode.callers[0].caller, 'process_input');
});

test('CallGraph - handles recursive cycles gracefully without infinite loop', () => {
  const code = `
    void func_b(int n);

    void func_a(int n) {
        if (n > 0) func_b(n - 1);
    }

    void func_b(int n) {
        if (n > 0) func_a(n - 1);
    }

    int main() {
        func_a(5);
        return 0;
    }
  `;

  const ast = parse(code);
  const cg = buildCallGraphFromAST(ast, 'cycle.c', code);

  const reachA = cg.computeReachability('func_a');
  assert.equal(reachA.reachable, true);
  assert.equal(reachA.status, 'ENTRYPOINT_REACHABLE');
  assert.equal(reachA.entryPoint, 'main');
  assert.ok(reachA.depth >= 1);

  const reachB = cg.computeReachability('func_b');
  assert.equal(reachB.reachable, true);
  assert.equal(reachB.status, 'ENTRYPOINT_REACHABLE');

  const ascii = cg.toAsciiGraph();
  assert.ok(ascii.includes('cycle/recurse'));
});

test('CallGraph - identifies unreachable dead code functions', () => {
  const code = `
    static void unused_helper(char *ptr) {
        /* dead code */
    }

    void active_task() {
        /* called */
    }

    int main() {
        active_task();
        return 0;
    }
  `;

  const ast = parse(code);
  const cg = buildCallGraphFromAST(ast, 'dead.c', code);

  const reachDead = cg.computeReachability('unused_helper');
  assert.equal(reachDead.reachable, false);
  assert.equal(reachDead.status, 'UNREACHABLE_DEAD_CODE');
  assert.equal(reachDead.depth, -1);
  assert.equal(reachDead.path.length, 0);

  const reachActive = cg.computeReachability('active_task');
  assert.equal(reachActive.reachable, true);
  assert.equal(reachActive.status, 'ENTRYPOINT_REACHABLE');
  assert.equal(reachActive.depth, 1);
  assert.equal(reachActive.path[0].function, 'main');
  assert.equal(reachActive.path[1].function, 'active_task');
});

test('ExploitabilityEngine - assigns high exploitability and P1 to reachable buffer overflow', () => {
  const code = `
    void vulnerable_copy(char *src) {
        char dest[32];
        strcpy(dest, src);
    }

    int main(int argc, char **argv) {
        vulnerable_copy(argv[1]);
        return 0;
    }
  `;

  const ast = parse(code);
  const cg = buildCallGraphFromAST(ast, 'test.c', code);

  const finding = {
    ruleId: 'C-SEC-001',
    title: 'Buffer Overflow',
    line: 4,
    file: 'test.c',
    message: "Insecure 'strcpy()' called without length check.",
    cwe: 'CWE-120',
    cvss: { score: 9.8, severity: 'CRITICAL' },
  };

  const engine = new ExploitabilityEngine();
  const triaged = engine.evaluateFinding(finding, cg, {
    getLineText: () => 'strcpy(dest, src);',
  });

  assert.equal(triaged.enclosingFunction, 'vulnerable_copy');
  assert.equal(triaged.reachability.reachable, true);
  assert.equal(triaged.reachability.entryPoint, 'main');
  assert.ok(triaged.exploitability.score >= 7.5);
  assert.equal(triaged.triage.priority, 'P1_IMMEDIATE_ACTION');
  assert.equal(triaged.triage.badge, 'P1-IMMEDIATE');
  assert.ok(triaged.triage.rationale.includes("entry point 'main'"));
});

test('ExploitabilityEngine - dampens score and triages unreachable dead code to P4', () => {
  const code = `
    static void dead_function(char *src) {
        char dest[32];
        strcpy(dest, src);
    }

    int main() {
        return 0;
    }
  `;

  const ast = parse(code);
  const cg = buildCallGraphFromAST(ast, 'dead.c', code);

  const finding = {
    ruleId: 'C-SEC-001',
    title: 'Buffer Overflow',
    line: 4,
    file: 'dead.c',
    message: "Insecure 'strcpy()' called.",
    cwe: 'CWE-120',
    cvss: { score: 9.8, severity: 'CRITICAL' },
  };

  const engine = new ExploitabilityEngine();
  const triaged = engine.evaluateFinding(finding, cg, {
    getLineText: () => 'strcpy(dest, src);',
  });

  assert.equal(triaged.enclosingFunction, 'dead_function');
  assert.equal(triaged.reachability.status, 'UNREACHABLE_DEAD_CODE');
  assert.ok(triaged.exploitability.score < 3.0);
  assert.equal(triaged.triage.priority, 'P4_LOW_OR_DEAD_CODE');
  assert.equal(triaged.triage.badge, 'P4-LOW');
  assert.ok(triaged.triage.rationale.includes('zero callers and is unreachable'));
});

test('SARIF Reporter - outputs codeFlows and triage metadata when reachability path exists', () => {
  const findings = [
    {
      ruleId: 'C-SEC-001',
      title: 'Buffer Overflow',
      line: 12,
      file: 'src/handler.c',
      message: 'Unbounded copy',
      cvss: { score: 9.8, severity: 'CRITICAL' },
      reachability: {
        status: 'ENTRYPOINT_REACHABLE',
        entryPoint: 'main',
        depth: 2,
        path: [
          { function: 'main', file: 'src/main.c', line: 10 },
          { function: 'parse_request', file: 'src/router.c', line: 45 },
          { function: 'copy_payload', file: 'src/handler.c', line: 12 },
        ],
      },
      exploitability: { score: 9.1, rating: 'CRITICAL' },
      triage: { priority: 'P1_IMMEDIATE_ACTION', badge: 'P1-IMMEDIATE' },
    },
  ];

  const sarifStr = formatSarifReport(findings);
  const sarif = JSON.parse(sarifStr);

  assert.equal(sarif.version, '2.1.0');
  const res = sarif.runs[0].results[0];
  assert.ok(res.codeFlows && res.codeFlows.length > 0);
  assert.equal(res.codeFlows[0].threadFlows[0].locations.length, 3);
  assert.equal(res.properties.triagePriority, 'P1_IMMEDIATE_ACTION');
  assert.equal(res.properties.exploitabilityScore, 9.1);
});

test('LSP Hover - enriches hover markdown with triage priority, exploitability, and call path', () => {
  const finding = {
    ruleId: 'C-SEC-001',
    title: 'Buffer Overflow',
    line: 20,
    cwe: 'CWE-120',
    cvss: { score: 9.8, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
    message: 'Unchecked copy into stack buffer.',
    reachability: {
      status: 'ENTRYPOINT_REACHABLE',
      entryPoint: 'main',
      depth: 1,
      path: [
        { function: 'main', line: 5 },
        { function: 'copy_data', line: 20 },
      ],
    },
    exploitability: { score: 8.9, rating: 'HIGH' },
    triage: {
      priority: 'P1_IMMEDIATE_ACTION',
      badge: 'P1-IMMEDIATE',
      rationale: 'Reachable from entry point main along a 1-hop path.',
    },
  };

  const md = formatHoverMarkdown(finding);
  assert.ok(md.includes('P1-IMMEDIATE'));
  assert.ok(md.includes('8.9/10.0'));
  assert.ok(md.includes('`main()` ➔ `copy_data()`'));
  assert.ok(md.includes('Reachable from entry point main'));
});

test('Audit - integrates triage and call graph options into result and summary', async () => {
  const fixture = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');
  const result = await audit(fixture, { triage: true, callGraph: true });

  assert.ok(result.allFindings.length > 0);
  assert.ok(result.callGraph instanceof CallGraph);
  assert.ok(result.summary.triage);
  assert.ok(result.summary.triage.p1Count >= 0);
  assert.ok(result.summary.triage.averageExploitability >= 0);

  const topFinding = result.allFindings[0];
  assert.ok(topFinding.triage);
  assert.ok(topFinding.exploitability);
});

test('CLI - runs scan with --triage and --call-graph flags', () => {
  const target = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');
  const res = spawnSync(
    process.execPath,
    [cliPath, 'scan', target, '--triage', '--call-graph'],
    { encoding: 'utf8' }
  );

  assert.equal(res.status, 0);
  assert.ok(res.stdout.includes('Triage Priority:'));
  assert.ok(res.stdout.includes('Average Exploitability Likelihood:'));
  assert.ok(res.stdout.includes('Call Graph & Entry Point Hierarchy'));
});

test('CLI - respects --min-exploitability filter flag', () => {
  const target = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');
  // Setting an impossibly high min-exploitability threshold of 10.5 filters out all findings
  const res = spawnSync(
    process.execPath,
    [cliPath, 'scan', target, '--min-exploitability', '10.5', '--format', 'json'],
    { encoding: 'utf8' }
  );

  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.equal(json.summary.total, 0);
});

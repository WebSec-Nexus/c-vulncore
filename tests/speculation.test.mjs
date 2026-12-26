// Unit & Integration Tests: Microarchitectural Speculation & Side-Channel Static Linting (v2.6.0)
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  SpectreV1Auditor,
  CacheTimingAuditor,
  SpeculationEngine,
  runSpeculationAudit,
} from '../src/speculation/index.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';

const vulnerableV1Fixture = path.resolve('fixtures/vulnerable/c_sec_024_spectre_v1.c');
const safeV1Fixture = path.resolve('fixtures/safe/c_sec_024_spectre_v1.c');
const vulnerableCtFixture = path.resolve('fixtures/vulnerable/c_sec_025_cache_timing.c');
const safeCtFixture = path.resolve('fixtures/safe/c_sec_025_cache_timing.c');

test('SpectreV1Auditor - detects bounds bypass gadget in vulnerable fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableV1Fixture);

  const v1 = findings.find((f) => f.ruleId === 'C-SEC-024');
  assert.ok(v1, 'Expected C-SEC-024 finding in vulnerable fixture');
  assert.equal(v1.severity, 'HIGH');
  assert.equal(v1.cwe, 'CWE-1037');
  assert.equal(v1.gadget?.array1, 'array1');
  assert.equal(v1.gadget?.array2, 'array2');
  assert.equal(v1.gadget?.boundCheckVar, 'x');
});

test('SpectreV1Auditor - verifies _mm_lfence() suppresses gadget detection in safe fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeV1Fixture);

  const v1 = findings.filter((f) => f.ruleId === 'C-SEC-024');
  assert.equal(v1.length, 0, 'Safe fixture with _mm_lfence() should have 0 C-SEC-024 findings');
});

test('SpectreV1Auditor - supports alternative barriers (array_index_nospec, lfence)', () => {
  const auditor = new SpectreV1Auditor();
  const code = `
    #include <stdint.h>
    unsigned int array1_size = 16;
    uint8_t array1[16];
    uint8_t array2[256 * 64];

    uint8_t victim(size_t x) {
        if (x < array1_size) {
            lfence();
            return array2[array1[x] * 64];
        }
        return 0;
    }
  `;
  const manager = new RuleManager();
  const findings = manager.auditSource(code);
  const v1 = findings.filter((f) => f.ruleId === 'C-SEC-024');
  assert.equal(v1.length, 0, 'lfence barrier should suppress C-SEC-024 finding');
});

test('CacheTimingAuditor - detects secret-dependent S-box table lookup', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(vulnerableCtFixture);

  const ct = findings.find((f) => f.ruleId === 'C-SEC-025' && f.speculationType === 'CACHE_TIMING_TABLE_LOOKUP');
  assert.ok(ct, 'Expected C-SEC-025 finding for secret-dependent table lookup');
  assert.equal(ct.sideChannel?.table, 'sbox');
  assert.equal(ct.severity, 'MEDIUM');
});

test('CacheTimingAuditor - verifies constant-time lookup suppresses timing findings in safe fixture', () => {
  const manager = new RuleManager();
  const findings = manager.auditFile(safeCtFixture);

  const ct = findings.filter((f) => f.ruleId === 'C-SEC-025');
  assert.equal(ct.length, 0, 'Safe fixture with constant-time lookup should have 0 C-SEC-025 findings');
});

test('CacheTimingAuditor - detects secret-dependent branching in crypto functions', () => {
  const code = `
    #include <stdint.h>
    void verify_token_vulnerable(const uint8_t *secret_key, size_t len) {
        for (size_t i = 0; i < len; i++) {
            if (secret_key[i] & 0x01) {
                do_something();
            }
        }
    }
  `;
  const manager = new RuleManager();
  const findings = manager.auditSource(code);
  const branchLeak = findings.find(
    (f) => f.ruleId === 'C-SEC-025' && f.speculationType === 'SECRET_DEPENDENT_BRANCH'
  );
  assert.ok(branchLeak, 'Expected C-SEC-025 for non-constant-time branching on secret variable');
  assert.equal(branchLeak.sideChannel?.secretVar, 'secret_key');
});

test('CacheTimingAuditor - detects speculative store bypass (Spectre-v4) hazard', () => {
  const code = `
    void ssb_hazard(int *p, int *q, int val) {
        *p = val;
        int stolen = *q;
        use_val(stolen);
    }
  `;
  const auditor = new CacheTimingAuditor();
  const manager = new RuleManager();
  const findings = manager.auditSource(code);
  const ssb = findings.find(
    (f) => f.ruleId === 'C-SEC-025' && f.speculationType === 'SPECULATIVE_STORE_BYPASS'
  );
  assert.ok(ssb, 'Expected C-SEC-025 for speculative store bypass hazard');
});

test('SpeculationEngine - coordinates audit and synthesizes remediation helpers', () => {
  const engine = new SpeculationEngine();
  const mockFinding = {
    ruleId: 'C-SEC-024',
    gadget: {
      boundCheckVar: 'idx',
      boundCheckLimit: 'arr_limit',
      array1: 'buf1',
      array2: 'buf2',
    },
  };

  const lfenceSnippet = engine.synthesizeLfenceFix(mockFinding);
  assert.ok(lfenceSnippet.includes('BARRIER_NOSPEC()'), 'Remediation snippet must contain BARRIER_NOSPEC');
  assert.ok(lfenceSnippet.includes('if (idx < arr_limit)'), 'Remediation snippet must preserve bounds guard');

  const ctHelper = engine.synthesizeConstantTimeHelper('sbox', 256);
  assert.ok(ctHelper.includes('constant_time_sbox_lookup'), 'Constant-time helper must declare function');
  assert.ok(ctHelper.includes('mask = -(uint8_t)(i == index)'), 'Constant-time helper must use bitwise masking');
});

test('Audit - CLI & API populates speculation summary metrics', async () => {
  const result = await audit(vulnerableV1Fixture, { speculation: true });
  assert.ok(result.summary.speculation, 'Expected summary.speculation object');
  assert.equal(result.summary.speculation.spectreV1Gadgets, 1);
  assert.equal(result.summary.speculation.totalViolations, 1);
});

test('LSP Hover - provides remediation guidance for C-SEC-024 and C-SEC-025', () => {
  const hover24 = formatHoverMarkdown({
    ruleId: 'C-SEC-024',
    title: 'Speculative Bounds Check Bypass (Spectre-v1)',
    cwe: 'CWE-1037',
    cvss: { score: 7.5, severity: 'HIGH' },
  });
  assert.ok(hover24.includes('_mm_lfence()'), 'Hover markdown for C-SEC-024 should mention _mm_lfence');

  const hover25 = formatHoverMarkdown({
    ruleId: 'C-SEC-025',
    title: 'Speculative Store Bypass & Cache Timing Side-Channel',
    cwe: 'CWE-1037',
    cvss: { score: 6.8, severity: 'MEDIUM' },
  });
  assert.ok(hover25.includes('constant_time_sbox_lookup'), 'Hover markdown for C-SEC-025 should mention constant_time_sbox_lookup');
});

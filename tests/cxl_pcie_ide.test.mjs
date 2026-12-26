// Test Suite: Hardware PCIe CXL Coherent Memory & Link Encryption Verifier (M28)
// CXL 2.0/3.0/3.1 Coherence & PCI-SIG PCIe 6.0 IDE Link Security
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import { preprocess } from '../src/core/c_preprocessor.mjs';
import {
  CxlCacheFindingType,
  PcieIdeFindingType,
  CXL_HARDWARE_CONSTANTS,
} from '../src/cxl/cxl_types.mjs';
import { CxlCoherentCacheAuditor } from '../src/cxl/cxl_coherent_cache_auditor.mjs';
import { PcieIdeCryptoAuditor } from '../src/cxl/pcie_ide_crypto_auditor.mjs';
import { CxlSafetyEngine, runCxlSafetyAudit } from '../src/cxl/cxl_engine.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';
import { formatConsoleReport, formatMarkdownReport } from '../src/reporters/index.mjs';
import { execFileSync } from 'node:child_process';

const VULN_CXL_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_058_cxl_cache_invalidation.c');
const SAFE_CXL_FIXTURE = path.resolve('fixtures/safe/c_sec_058_cxl_cache_invalidation.c');
const VULN_IDE_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_059_pcie_ide_key_desync.c');
const SAFE_IDE_FIXTURE = path.resolve('fixtures/safe/c_sec_059_pcie_ide_key_desync.c');

function parseFixture(filePath) {
  const code = fs.readFileSync(filePath, 'utf8');
  const pp = preprocess(code);
  const ast = parse(pp.preprocessedSource);
  return { code, ast, context: { source: code, lines: code.split(/\r?\n/) } };
}

// -----------------------------------------------------------------------------
// Test Scenarios: C-SEC-058 (CXL Coherent Memory Cache Invalidation Bypass)
// -----------------------------------------------------------------------------

test('CxlCoherentCacheAuditor - detects cache invalidation omission on cxl_mem_write', () => {
  const { ast, context } = parseFixture(VULN_CXL_FIXTURE);
  const auditor = new CxlCoherentCacheAuditor();
  const result = auditor.auditCoherentCacheAst(ast, VULN_CXL_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === CxlCacheFindingType.CACHE_INVALIDATION_OMISSION && f.line === 36
  );
  assert.ok(finding, 'Expected CACHE_INVALIDATION_OMISSION on line 36');
  assert.strictEqual(finding.ruleId, 'C-SEC-058');
  assert.strictEqual(finding.severity, 'CRITICAL');
  assert.strictEqual(finding.cwe, 'CWE-662');
  assert.match(finding.message, /cxl_mem_write/);
  assert.match(finding.remediation, /clwb/);
});

test('CxlCoherentCacheAuditor - detects direct store to coherent buffer without flush', () => {
  const { ast, context } = parseFixture(VULN_CXL_FIXTURE);
  const auditor = new CxlCoherentCacheAuditor();
  const result = auditor.auditCoherentCacheAst(ast, VULN_CXL_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === CxlCacheFindingType.CACHE_INVALIDATION_OMISSION && f.line === 42
  );
  assert.ok(finding, 'Expected direct store CACHE_INVALIDATION_OMISSION on line 42');
  assert.strictEqual(finding.ruleId, 'C-SEC-058');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.match(finding.message, /cxl_cache_line/);
});

test('CxlCoherentCacheAuditor - detects bias flip race condition without transaction drainage', () => {
  const { ast, context } = parseFixture(VULN_CXL_FIXTURE);
  const auditor = new CxlCoherentCacheAuditor();
  const result = auditor.auditCoherentCacheAst(ast, VULN_CXL_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === CxlCacheFindingType.COHERENT_BIAS_FLIP_RACE
  );
  assert.ok(finding, 'Expected COHERENT_BIAS_FLIP_RACE finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-058');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.match(finding.message, /cxl_dev_bias_flip/);
  assert.match(finding.remediation, /cxl_drain_transactions/);
  assert.strictEqual(result.summary.biasFlipRaces, 1);
});

test('CxlCoherentCacheAuditor - detects stale directory snoop forwarding without back-invalidation', () => {
  const { ast, context } = parseFixture(VULN_CXL_FIXTURE);
  const auditor = new CxlCoherentCacheAuditor();
  const result = auditor.auditCoherentCacheAst(ast, VULN_CXL_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === CxlCacheFindingType.STALE_DIRECTORY_STATE_LEAK
  );
  assert.ok(finding, 'Expected STALE_DIRECTORY_STATE_LEAK finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-058');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.match(finding.message, /cxl_snoop_response/);
  assert.match(finding.remediation, /cxl_back_invalidate/);
  assert.strictEqual(result.summary.staleDirectoryLeaks, 1);
});

test('CxlCoherentCacheAuditor - detects speculative cache fill without speculation barrier', () => {
  const { ast, context } = parseFixture(VULN_CXL_FIXTURE);
  const auditor = new CxlCoherentCacheAuditor();
  const result = auditor.auditCoherentCacheAst(ast, VULN_CXL_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === CxlCacheFindingType.CACHE_POLLUTION_SPECULATIVE_FILL
  );
  assert.ok(finding, 'Expected CACHE_POLLUTION_SPECULATIVE_FILL finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-058');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-400');
  assert.match(finding.message, /lfence/);
  assert.strictEqual(result.summary.speculativePollutions, 1);
});

test('CxlCoherentCacheAuditor - verifies safe fixture has zero C-SEC-058 findings', () => {
  const { ast, context } = parseFixture(SAFE_CXL_FIXTURE);
  const auditor = new CxlCoherentCacheAuditor();
  const result = auditor.auditCoherentCacheAst(ast, SAFE_CXL_FIXTURE, context);

  assert.strictEqual(result.findings.length, 0, 'Safe fixture must have 0 findings');
  assert.strictEqual(result.summary.totalViolations, 0);
  assert.strictEqual(result.summary.invalidationOmissions, 0);
  assert.strictEqual(result.summary.biasFlipRaces, 0);
  assert.strictEqual(result.summary.staleDirectoryLeaks, 0);
  assert.strictEqual(result.summary.speculativePollutions, 0);
});

// -----------------------------------------------------------------------------
// Test Scenarios: C-SEC-059 (PCIe IDE Link Session Key Desynchronization)
// -----------------------------------------------------------------------------

test('PcieIdeCryptoAuditor - detects key epoch rollover race without stream pause and drain', () => {
  const { ast, context } = parseFixture(VULN_IDE_FIXTURE);
  const auditor = new PcieIdeCryptoAuditor();
  const result = auditor.auditPcieIdeAst(ast, VULN_IDE_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === PcieIdeFindingType.KEY_RENEGOTIATION_RACE
  );
  assert.ok(finding, 'Expected KEY_RENEGOTIATION_RACE finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-059');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-362');
  assert.match(finding.message, /pcie_ide_key_refresh/);
  assert.match(finding.remediation, /pcie_ide_pause_stream/);
  assert.strictEqual(result.summary.keyRenegotiationRaces, 1);
});

test('PcieIdeCryptoAuditor - detects unencrypted sensitive sideband dispatch', () => {
  const { ast, context } = parseFixture(VULN_IDE_FIXTURE);
  const auditor = new PcieIdeCryptoAuditor();
  const result = auditor.auditPcieIdeAst(ast, VULN_IDE_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === PcieIdeFindingType.UNENCRYPTED_SIDEBAND_TRANSACTION
  );
  assert.ok(finding, 'Expected UNENCRYPTED_SIDEBAND_TRANSACTION finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-059');
  assert.strictEqual(finding.severity, 'CRITICAL');
  assert.strictEqual(finding.cwe, 'CWE-319');
  assert.match(finding.message, /pcie_send_sideband/);
  assert.strictEqual(result.summary.unencryptedSidebandViolations, 1);
});

test('PcieIdeCryptoAuditor - detects stream ID assignment without hardware limit validation', () => {
  const { ast, context } = parseFixture(VULN_IDE_FIXTURE);
  const auditor = new PcieIdeCryptoAuditor();
  const result = auditor.auditPcieIdeAst(ast, VULN_IDE_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === PcieIdeFindingType.IDE_STREAM_ID_DESYNC
  );
  assert.ok(finding, 'Expected IDE_STREAM_ID_DESYNC finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-059');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-320');
  assert.match(finding.message, /stream_id/);
  assert.match(finding.remediation, /pcie_ide_max_streams/);
  assert.strictEqual(result.summary.streamIdDesyncs, 1);
});

test('PcieIdeCryptoAuditor - detects non-constant-time memcmp in MAC verification', () => {
  const { ast, context } = parseFixture(VULN_IDE_FIXTURE);
  const auditor = new PcieIdeCryptoAuditor();
  const result = auditor.auditPcieIdeAst(ast, VULN_IDE_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === PcieIdeFindingType.MAC_VERIFICATION_BYPASS
  );
  assert.ok(finding, 'Expected MAC_VERIFICATION_BYPASS finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-059');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-320');
  assert.match(finding.message, /memcmp/);
  assert.match(finding.remediation, /CRYPTO_memcmp/);
  assert.strictEqual(result.summary.macVerificationBypasses, 1);
});

test('PcieIdeCryptoAuditor - verifies safe fixture has zero C-SEC-059 findings', () => {
  const { ast, context } = parseFixture(SAFE_IDE_FIXTURE);
  const auditor = new PcieIdeCryptoAuditor();
  const result = auditor.auditPcieIdeAst(ast, SAFE_IDE_FIXTURE, context);

  assert.strictEqual(result.findings.length, 0, 'Safe fixture must have 0 findings');
  assert.strictEqual(result.summary.totalViolations, 0);
  assert.strictEqual(result.summary.keyRenegotiationRaces, 0);
  assert.strictEqual(result.summary.unencryptedSidebandViolations, 0);
  assert.strictEqual(result.summary.streamIdDesyncs, 0);
  assert.strictEqual(result.summary.macVerificationBypasses, 0);
});

// -----------------------------------------------------------------------------
// Engine, Report, CLI, and LSP Integration Tests
// -----------------------------------------------------------------------------

test('CxlSafetyEngine - coordinates audits and synthesizes safe CXL cache flush and bias transition', () => {
  const engine = new CxlSafetyEngine();
  const cCode = engine.synthesizeCxlCacheFlushInvalidate();

  assert.match(cCode, /_mm_clwb/);
  assert.match(cCode, /_mm_sfence/);
  assert.match(cCode, /cxl_safe_coherent_flush_invalidate/);
  assert.match(cCode, /cxl_safe_bias_transition/);
  assert.match(cCode, /__atomic_load_n/);
});

test('CxlSafetyEngine - synthesizes verified PCIe IDE key rollover and TLP wrapper', () => {
  const engine = new CxlSafetyEngine();
  const cCode = engine.synthesizeVerifiedPcieIdeKeyRenegotiation();

  assert.match(cCode, /cxl_ide_constant_time_memcmp/);
  assert.match(cCode, /pcie_ide_safe_epoch_rollover/);
  assert.match(cCode, /stream_paused/);
  assert.match(cCode, /in_flight_tlps/);

  const tlpCode = engine.synthesizePcieIdeTlpProtection();
  assert.match(tlpCode, /pcie_ide_wrap_tlp/);
});

test('Audit API - integrates CXL options into result and summary', async () => {
  const result = await audit(VULN_CXL_FIXTURE, { cxl: true });
  assert.ok(result.summary.cxl, 'Expected result.summary.cxl');
  assert.ok(result.summary.cxl.totalCxlViolations >= 3);
  assert.ok(result.cxlResults, 'Expected result.cxlResults');

  const report = formatConsoleReport(result.allFindings, result.summary);
  assert.match(report, /PCIe CXL Coherent Memory & Link Encryption/);
  assert.match(report, /C-SEC-058/);

  const mdReport = formatMarkdownReport(result.allFindings, result.summary);
  assert.match(mdReport, /PCIe CXL Coherent Memory & Link Encryption/);
});

test('CLI - runs scan with --cxl, --cxl-cache, --pcie-ide, and --cxl-protocol flags', () => {
  const nodeExe = process.execPath;
  const cliScript = path.resolve('bin/c-vulncore.mjs');

  const out = execFileSync(nodeExe, [
    cliScript,
    'scan',
    VULN_CXL_FIXTURE,
    '--cxl',
    '--cxl-cache',
    '--cxl-protocol',
    'cxl.cache',
    '--format',
    'json',
  ], { encoding: 'utf8' });

  const parsed = JSON.parse(out);
  assert.ok(parsed.findings.length >= 3);
  assert.ok(parsed.findings.some((f) => f.ruleId === 'C-SEC-058'));
});

test('LSP Hover - provides remediation guidance for C-SEC-058 and C-SEC-059', () => {
  const hover58 = formatHoverMarkdown({
    ruleId: 'C-SEC-058',
    title: 'CXL Cache Invalidation Bypass',
    cwe: 'CWE-662',
    owasp: 'A04:2026',
    cvss: { score: 9.1, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H' },
    message: 'Test message',
  });
  assert.match(hover58, /clwb/);
  assert.match(hover58, /cxl_cache_invalidate/);

  const hover59 = formatHoverMarkdown({
    ruleId: 'C-SEC-059',
    title: 'PCIe IDE Key Desync',
    cwe: 'CWE-320',
    owasp: 'A02:2026',
    cvss: { score: 8.7, severity: 'HIGH', vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N' },
    message: 'Test message',
  });
  assert.match(hover59, /pcie_ide_pause_stream/);
  assert.match(hover59, /CRYPTO_memcmp/);
});

test('LSP Code Actions - generates QuickFix actions for C-SEC-058 and C-SEC-059', () => {
  const uri = 'file:///dummy.c';
  const text = 'cxl_mem_write(dev, addr, val, len);\npcie_ide_key_refresh(stream, key, epoch);\n';
  const range = { start: { line: 0, character: 0 }, end: { line: 0, character: 30 } };

  const actions58 = generateCodeActions(uri, text, range, {
    diagnostics: [{
      code: 'C-SEC-058',
      message: 'CXL Coherent Cache Invalidation Omission',
      range,
    }],
  });
  assert.ok(actions58.length >= 1);
  assert.match(actions58[0].title, /QuickFix/);
  assert.match(actions58[0].edit.changes[uri][0].newText, /_mm_clwb/);

  const actions59 = generateCodeActions(uri, text, range, {
    diagnostics: [{
      code: 'C-SEC-059',
      message: 'PCIe IDE Key Epoch Rollover Race',
      range,
    }],
  });
  assert.ok(actions59.length >= 1);
  assert.match(actions59[0].title, /QuickFix/);
  assert.match(actions59[0].edit.changes[uri][0].newText, /pcie_ide_pause_stream/);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  audit,
  parse,
  UcieProtocolType,
  UcieFlitFormat,
  UcieLinkFindingType,
  DieAttestationFindingType,
  UcieLinkEncryptionAuditor,
  DieAttestationAuditor,
  UcieSafetyEngine,
  runUcieSafetyAudit,
  formatConsoleReport,
  formatMarkdownReport,
  formatSarifReport,
} from '../src/index.mjs';
import { rule as r62 } from '../src/rules/r62_ucie_link_unencrypted_replay.mjs';
import { rule as r63 } from '../src/rules/r63_multi_die_attestation_debug_bypass.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';

const VULN_LINK_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_062_ucie_link_unencrypted_replay.c');
const SAFE_LINK_FIXTURE = path.resolve('fixtures/safe/c_sec_062_ucie_link_unencrypted_replay.c');
const VULN_ATT_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_063_multi_die_attestation_debug_bypass.c');
const SAFE_ATT_FIXTURE = path.resolve('fixtures/safe/c_sec_063_multi_die_attestation_debug_bypass.c');

test('UcieLinkEncryptionAuditor - detects all C-SEC-062 defects in vulnerable fixture', () => {
  const source = fs.readFileSync(VULN_LINK_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new UcieLinkEncryptionAuditor();
  const res = auditor.auditLinkEncryptionAst(ast, VULN_LINK_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.ucieLinkAudited, true);
  assert.ok(res.findings.length >= 4);

  const types = new Set(res.findings.map((f) => f.findingType));
  assert.ok(types.has(UcieLinkFindingType.UNENCRYPTED_APERTURE_TRANSMIT));
  assert.ok(types.has(UcieLinkFindingType.KEY_EPOCH_ROLLOVER_EXHAUSTION));
  assert.ok(types.has(UcieLinkFindingType.FLIT_MAC_VERIFICATION_BYPASS));
  assert.ok(types.has(UcieLinkFindingType.REPLAY_COUNTER_CHECK_OMISSION));

  for (const f of res.findings) {
    assert.equal(f.ruleId, 'C-SEC-062');
  }
});

test('UcieLinkEncryptionAuditor - produces 0 findings on safe fixture', () => {
  const source = fs.readFileSync(SAFE_LINK_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new UcieLinkEncryptionAuditor();
  const res = auditor.auditLinkEncryptionAst(ast, SAFE_LINK_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.ucieLinkAudited, true);
  assert.equal(res.findings.length, 0);
});

test('DieAttestationAuditor - detects all C-SEC-063 defects in vulnerable fixture', () => {
  const source = fs.readFileSync(VULN_ATT_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new DieAttestationAuditor();
  const res = auditor.auditDieAttestationAst(ast, VULN_ATT_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.dieAttestationAudited, true);
  assert.equal(res.findings.length, 3);

  const types = new Set(res.findings.map((f) => f.findingType));
  assert.ok(types.has(DieAttestationFindingType.SPDM_ATTESTATION_CHAIN_BYPASS));
  assert.ok(types.has(DieAttestationFindingType.DMA_APERTURE_ISOLATION_OMISSION));
  assert.ok(types.has(DieAttestationFindingType.DEBUG_PORT_UNLOCK_EXPOSURE));

  for (const f of res.findings) {
    assert.equal(f.ruleId, 'C-SEC-063');
  }
});

test('DieAttestationAuditor - produces 0 findings on safe fixture', () => {
  const source = fs.readFileSync(SAFE_ATT_FIXTURE, 'utf8');
  const ast = parse(source);
  const auditor = new DieAttestationAuditor();
  const res = auditor.auditDieAttestationAst(ast, SAFE_ATT_FIXTURE, {
    source,
    lines: source.split(/\r?\n/),
  });

  assert.equal(res.summary.dieAttestationAudited, true);
  assert.equal(res.findings.length, 0);
});

test('UcieSafetyEngine - skips non-UCIe source files cleanly', () => {
  const source = 'int add(int a, int b) { return a + b; }\n';
  const ast = parse(source);
  const res = runUcieSafetyAudit(ast, 'math.c', { source });
  assert.equal(res.summary.ucieAudited, false);
  assert.equal(res.findings.length, 0);
});

test('UcieSafetyEngine - synthesizes hardened C11 chiplet safety helpers', () => {
  const engine = new UcieSafetyEngine({ ucieProtocol: UcieProtocolType.STREAMING });

  const flitCode = engine.synthesizeUcieAuthenticatedFlitTransfer({ flitFormat: UcieFlitFormat.FLIT_256B });
  assert.match(flitCode, /UCIE_FLIT_BYTES 256/);
  assert.match(flitCode, /ucie_key_epoch_rollover/);
  assert.match(flitCode, /ucie_hardware_gcm_encrypt/);

  const attCode = engine.synthesizeVerifiedDieAttestationHandshake();
  assert.match(attCode, /dice_verify_chain/);
  assert.match(attCode, /spdm_get_measurements/);
  assert.match(attCode, /spdm_challenge/);

  const dmaCode = engine.synthesizeCrossChipletApertureIsolationGuard();
  assert.match(dmaCode, /is_security_locked/);
  assert.match(dmaCode, /is_fuse_blown/);
  assert.match(dmaCode, /allowed_die_mask/);
});

test('Rules r62 and r63 - verify CVSS metadata and rule execution', () => {
  assert.equal(r62.id, 'C-SEC-062');
  assert.equal(r62.cvss.score, 8.8);
  assert.equal(r62.cvss.severity, 'HIGH');

  assert.equal(r63.id, 'C-SEC-063');
  assert.equal(r63.cvss.score, 9.0);
  assert.equal(r63.cvss.severity, 'CRITICAL');

  const src = fs.readFileSync(VULN_LINK_FIXTURE, 'utf8');
  const ast = parse(src);
  const ctx = { filePath: VULN_LINK_FIXTURE, source: src, lines: src.split(/\r?\n/), options: {} };
  const f62 = r62.check(ast, ctx);
  assert.ok(f62.length >= 4);
  assert.ok(Array.isArray(ctx.ucieResults));
});

test('Audit API & Reporters - populates summary.ucie and formats Console/Markdown/SARIF', async () => {
  const res = await audit(VULN_ATT_FIXTURE, {
    ucie: true,
    ucieProtocol: UcieProtocolType.STREAMING,
    scaOnly: false,
  });

  assert.ok(res.summary.ucie);
  assert.equal(res.summary.ucie.dieAttestationViolations, 3);
  assert.equal(res.summary.ucie.ucieProtocol, 'streaming');

  const consoleOut = formatConsoleReport(res.allFindings, res.summary);
  assert.match(consoleOut, /Silicon Die-to-Die UCIe Chiplet Safety/);
  assert.match(consoleOut, /\[DIE_ATT:/);

  const mdOut = formatMarkdownReport(res.allFindings, res.summary);
  assert.match(mdOut, /Silicon Die-to-Die UCIe Chiplet Interconnect & Attestation Matrix/);
  assert.match(mdOut, /C-SEC-063/);

  const sarifOut = JSON.parse(formatSarifReport(res.allFindings));
  assert.ok(sarifOut.runs[0].tool.driver.rules.some((r) => r.id === 'C-SEC-063'));
});

test('LSP Hover & Code Actions - provides remediation guidance for C-SEC-062 and C-SEC-063', () => {
  const f62 = {
    ruleId: 'C-SEC-062',
    title: 'UCIe Chiplet Link Unencrypted Aperture & Replay Defect',
    cwe: 'CWE-319',
    owasp: 'A02:2026 - Cryptographic Failures',
    cvss: { score: 8.8, severity: 'HIGH', vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N' },
    line: 10,
    file: 'ucie_link.c',
  };

  const hover62 = formatHoverMarkdown(f62);
  assert.match(hover62, /C-SEC-062/);
  assert.match(hover62, /AES-GCM-256/);

  const f63 = {
    ruleId: 'C-SEC-063',
    title: 'Multi-Die DICE Attestation Chain & Debug Unlock Bypass',
    cwe: 'CWE-287',
    owasp: 'A07:2026 - Identification and Authentication Failures',
    cvss: { score: 9.0, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' },
    line: 20,
    file: 'die_att.c',
  };

  const hover63 = formatHoverMarkdown(f63);
  assert.match(hover63, /C-SEC-063/);
  assert.match(hover63, /DICE/);

  const actions62 = generateCodeActions(
    'file:///ucie.c',
    '  ucie_send_flit(link, buf, 0);',
    { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
    { diagnostics: [{ code: 'C-SEC-062', range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } } }] }
  );
  assert.ok(actions62.length > 0);
  assert.match(actions62[0].title, /AES-GCM-256/);

  const actions63 = generateCodeActions(
    'file:///die.c',
    '  ucie_init_die(die);',
    { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
    { diagnostics: [{ code: 'C-SEC-063', range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } } }] }
  );
  assert.ok(actions63.length > 0);
  assert.match(actions63[0].title, /DICE\/SPDM/);
});

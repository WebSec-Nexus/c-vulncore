// Test Suite: Hardware Root-of-Trust SPI/I3C Bus Cryptographic Interceptor & TPM 2.0 Command State Verifier (M26)
// Pure Node.js ESM - Zero third-party runtime dependencies

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import { preprocess } from '../src/core/c_preprocessor.mjs';
import {
  BusProtocolType,
  BusCryptoFindingType,
  BusCryptoAuditor,
  TpmCommandPhase,
  TpmStateFindingType,
  TpmStateAuditor,
  RotSafetyEngine,
  runRotSafetyAudit,
} from '../src/rot/index.mjs';
import { audit } from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateCodeActions } from '../src/lsp/code_actions.mjs';
import { formatConsoleReport, formatMarkdownReport } from '../src/reporters/index.mjs';

const VULN_BUS_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_054_hardware_bus_interception.c');
const SAFE_BUS_FIXTURE = path.resolve('fixtures/safe/c_sec_054_hardware_bus_interception.c');
const VULN_TPM_FIXTURE = path.resolve('fixtures/vulnerable/c_sec_055_tpm_command_state.c');
const SAFE_TPM_FIXTURE = path.resolve('fixtures/safe/c_sec_055_tpm_command_state.c');

function parseFixture(filePath) {
  const code = fs.readFileSync(filePath, 'utf8');
  const pp = preprocess(code);
  const ast = parse(pp.preprocessedSource);
  return { code, ast, context: { source: code, lines: code.split(/\r?\n/) } };
}

test('BusCryptoAuditor - detects unencrypted sensitive SPI/I3C bus transfers in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_BUS_FIXTURE);
  const auditor = new BusCryptoAuditor();
  const result = auditor.auditBusCryptoAst(ast, VULN_BUS_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === BusCryptoFindingType.ROT_UNENCRYPTED_BUS_TRANSFER
  );
  assert.ok(finding, 'Expected ROT_UNENCRYPTED_BUS_TRANSFER finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-054');
  assert.strictEqual(finding.severity, 'CRITICAL');
  assert.strictEqual(finding.cwe, 'CWE-319');
  assert.match(finding.message, /TPMA_SESSION_ENCRYPT|spdm_secured_message|aes_gcm_encrypt/);
  assert.ok(result.summary.unencryptedTransferViolations >= 1);
});

test('BusCryptoAuditor - detects missing bus frame HMAC authentication and length validation in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_BUS_FIXTURE);
  const auditor = new BusCryptoAuditor();
  const result = auditor.auditBusCryptoAst(ast, VULN_BUS_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === BusCryptoFindingType.ROT_MISSING_BUS_HMAC_AUTH
  );
  assert.ok(finding, 'Expected ROT_MISSING_BUS_HMAC_AUTH finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-054');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-345');
  assert.match(finding.message, /hmac_verify|MAX_BUS_FRAME/);
  assert.ok(result.summary.missingHmacAuthViolations >= 1);
});

test('BusCryptoAuditor - detects privileged RoT bus command replay vulnerability in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_BUS_FIXTURE);
  const auditor = new BusCryptoAuditor();
  const result = auditor.auditBusCryptoAst(ast, VULN_BUS_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === BusCryptoFindingType.ROT_BUS_COMMAND_REPLAY
  );
  assert.ok(finding, 'Expected ROT_BUS_COMMAND_REPLAY finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-054');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-294');
  assert.match(finding.message, /seq_num|anti-replay|nonce_verify/);
  assert.ok(result.summary.commandReplayViolations >= 1);
});

test('BusCryptoAuditor - detects unchecked physical tamper status and unscrubbed DMA buffer in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_BUS_FIXTURE);
  const auditor = new BusCryptoAuditor();
  const result = auditor.auditBusCryptoAst(ast, VULN_BUS_FIXTURE, context);

  const findings = result.findings.filter(
    (f) => f.findingType === BusCryptoFindingType.ROT_PHYSICAL_TAMPER_UNCHECKED
  );
  assert.ok(findings.length >= 1, 'Expected ROT_PHYSICAL_TAMPER_UNCHECKED finding');
  assert.strictEqual(findings[0].ruleId, 'C-SEC-054');
  assert.strictEqual(findings[0].severity, 'HIGH');
  assert.strictEqual(findings[0].cwe, 'CWE-354');
  assert.ok(
    findings.some((f) => /ROT_TAMPER_STS|memset_s|memzero_explicit/.test(f.message)),
    'Expected tamper status or DMA zeroization diagnostic message'
  );
  assert.ok(result.summary.physicalTamperViolations >= 1);
});

test('BusCryptoAuditor - verifies safe hardware bus fixture has zero findings and exposes protocol enums', () => {
  assert.strictEqual(BusProtocolType.SPI, 'SPI');
  assert.strictEqual(BusProtocolType.I3C, 'I3C');
  assert.strictEqual(BusProtocolType.ESPI, 'ESPI');
  assert.strictEqual(BusProtocolType.MCTP_SPDM, 'MCTP_SPDM');
  assert.strictEqual(BusProtocolType.GENERIC_BUS, 'GENERIC_BUS');

  const { ast, context } = parseFixture(SAFE_BUS_FIXTURE);
  const auditor = new BusCryptoAuditor();
  const result = auditor.auditBusCryptoAst(ast, SAFE_BUS_FIXTURE, context);

  assert.strictEqual(result.findings.length, 0, 'Safe hardware bus fixture must have zero findings');
  assert.strictEqual(result.summary.totalBusViolations, 0);
  assert.strictEqual(result.summary.detectedProtocol, BusProtocolType.MCTP_SPDM);
});

test('TpmStateAuditor - detects stale qualifying nonce and missing extraData verification in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_TPM_FIXTURE);
  const auditor = new TpmStateAuditor();
  const result = auditor.auditTpmStateAst(ast, VULN_TPM_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === TpmStateFindingType.TPM_STALE_QUOTE_NONCE
  );
  assert.ok(finding, 'Expected TPM_STALE_QUOTE_NONCE finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-055');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-294');
  assert.match(finding.message, /qualifying|const_time_memeq|freshness/i);
  assert.ok(result.summary.staleQuoteNonceViolations >= 1);
});

test('TpmStateAuditor - detects TPM 2.0 command sequence desynchronization in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_TPM_FIXTURE);
  const auditor = new TpmStateAuditor();
  const result = auditor.auditTpmStateAst(ast, VULN_TPM_FIXTURE, context);

  const findings = result.findings.filter(
    (f) => f.findingType === TpmStateFindingType.TPM_COMMAND_SEQUENCE_DESYNC
  );
  assert.ok(findings.length >= 1, 'Expected TPM_COMMAND_SEQUENCE_DESYNC finding');
  assert.strictEqual(findings[0].ruleId, 'C-SEC-055');
  assert.strictEqual(findings[0].severity, 'HIGH');
  assert.strictEqual(findings[0].cwe, 'CWE-345');
  assert.ok(result.summary.commandSequenceDesyncViolations >= 1);
});

test('TpmStateAuditor - detects unverified Esys_PolicyAuthorize checkTicket in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_TPM_FIXTURE);
  const auditor = new TpmStateAuditor();
  const result = auditor.auditTpmStateAst(ast, VULN_TPM_FIXTURE, context);

  const finding = result.findings.find(
    (f) => f.findingType === TpmStateFindingType.TPM_POLICY_AUTHORIZE_UNVERIFIED
  );
  assert.ok(finding, 'Expected TPM_POLICY_AUTHORIZE_UNVERIFIED finding');
  assert.strictEqual(finding.ruleId, 'C-SEC-055');
  assert.strictEqual(finding.severity, 'HIGH');
  assert.strictEqual(finding.cwe, 'CWE-862');
  assert.match(finding.message, /Esys_VerifySignature|checkTicket/i);
  assert.ok(result.summary.policyAuthorizeUnverifiedViolations >= 1);
});

test('TpmStateAuditor - detects unflushed transient/session TPM handle leaks in vulnerable fixture', () => {
  const { ast, context } = parseFixture(VULN_TPM_FIXTURE);
  const auditor = new TpmStateAuditor();
  const result = auditor.auditTpmStateAst(ast, VULN_TPM_FIXTURE, context);

  const findings = result.findings.filter(
    (f) => f.findingType === TpmStateFindingType.TPM_HANDLE_LEAK_UNFLUSHED
  );
  assert.ok(findings.length >= 1, 'Expected TPM_HANDLE_LEAK_UNFLUSHED finding');
  assert.strictEqual(findings[0].ruleId, 'C-SEC-055');
  assert.strictEqual(findings[0].severity, 'MEDIUM');
  assert.strictEqual(findings[0].cwe, 'CWE-401');
  assert.match(findings[0].message, /Esys_FlushContext|TPM2_FlushContext/);
  assert.ok(result.summary.handleLeakViolations >= 1);
});

test('TpmStateAuditor - verifies safe TPM 2.0 command state fixture has zero findings and exposes phases', () => {
  assert.strictEqual(TpmCommandPhase.IDLE, 'IDLE');
  assert.strictEqual(TpmCommandPhase.PRIMARY_CREATED, 'PRIMARY_CREATED');
  assert.strictEqual(TpmCommandPhase.SESSION_STARTED, 'SESSION_STARTED');
  assert.strictEqual(TpmCommandPhase.POLICY_BOUND, 'POLICY_BOUND');
  assert.strictEqual(TpmCommandPhase.QUOTED_OR_UNSEALED, 'QUOTED_OR_UNSEALED');
  assert.strictEqual(TpmCommandPhase.FLUSHED, 'FLUSHED');

  const { ast, context } = parseFixture(SAFE_TPM_FIXTURE);
  const auditor = new TpmStateAuditor();
  const result = auditor.auditTpmStateAst(ast, SAFE_TPM_FIXTURE, context);

  assert.strictEqual(result.findings.length, 0, 'Safe TPM command state fixture must have zero findings');
  assert.strictEqual(result.summary.totalTpmStateViolations, 0);
});

test('RotSafetyEngine - coordinates auditAll, runRotSafetyAudit, and synthesizes C11 remediation code', () => {
  const engine = new RotSafetyEngine();

  const busVuln = parseFixture(VULN_BUS_FIXTURE);
  const busAudit = engine.auditAll(busVuln.ast, VULN_BUS_FIXTURE, busVuln.context);
  assert.ok(busAudit.findings.some((f) => f.ruleId === 'C-SEC-054'));
  assert.ok(busAudit.summary.rotAudited);
  assert.ok(busAudit.summary.totalViolations >= 4);

  const tpmSafe = parseFixture(SAFE_TPM_FIXTURE);
  const tpmSafeAudit = runRotSafetyAudit(tpmSafe.ast, SAFE_TPM_FIXTURE, {}, tpmSafe.context);
  assert.strictEqual(tpmSafeAudit.findings.length, 0);
  assert.strictEqual(tpmSafeAudit.summary.totalViolations, 0);

  const spiC = engine.synthesizeAuthenticatedSpiTransfer('spi');
  assert.match(spiC, /spi_sync/);
  assert.match(spiC, /aes_gcm_encrypt/);
  assert.match(spiC, /hmac_verify/);
  assert.match(spiC, /MAX_BUS_FRAME/);
  assert.match(spiC, /seq_num/);
  assert.match(spiC, /ROT_TAMPER_STS/);
  assert.match(spiC, /memset_s/);

  const tpmC = engine.synthesizeVerifiedTpmPolicyQuoteSequence();
  assert.match(tpmC, /Esys_CreatePrimary/);
  assert.match(tpmC, /ESYS_TR_RH_OWNER/);
  assert.match(tpmC, /Esys_StartAuthSession/);
  assert.match(tpmC, /TPMA_SESSION_ENCRYPT/);
  assert.match(tpmC, /Esys_VerifySignature/);
  assert.match(tpmC, /Esys_PolicyAuthorize/);
  assert.match(tpmC, /Esys_Quote/);
  assert.match(tpmC, /const_time_memeq/);
  assert.match(tpmC, /Esys_FlushContext/);
});

test('Audit - API populates result.summary.rot and C-SEC-054 / C-SEC-055 findings', async () => {
  const busRes = await audit(VULN_BUS_FIXTURE, { sastOnly: true, rot: true });
  assert.ok(busRes.allFindings.some((f) => f.ruleId === 'C-SEC-054'), 'Expected C-SEC-054 findings');
  assert.ok(busRes.summary.rot, 'Expected summary.rot on bus interception audit');
  assert.ok(busRes.summary.rot.totalRotViolations > 0);
  assert.ok(busRes.summary.rot.busInterceptionViolations > 0);
  assert.ok(busRes.summary.rot.unencryptedTransferViolations > 0);
  assert.ok(busRes.summary.rot.missingHmacAuthViolations > 0);
  assert.ok(busRes.summary.rot.commandReplayViolations > 0);
  assert.ok(busRes.summary.rot.physicalTamperViolations > 0);
  assert.strictEqual(typeof busRes.summary.rot.tpmStateViolations, 'number');
  assert.strictEqual(typeof busRes.summary.rot.rotProtocol, 'string');

  const tpmRes = await audit(VULN_TPM_FIXTURE, { sastOnly: true, rot: true });
  assert.ok(tpmRes.allFindings.some((f) => f.ruleId === 'C-SEC-055'), 'Expected C-SEC-055 findings');
  assert.ok(tpmRes.summary.rot, 'Expected summary.rot on TPM command state audit');
  assert.ok(tpmRes.summary.rot.totalRotViolations > 0);
  assert.ok(tpmRes.summary.rot.tpmStateViolations > 0);
  assert.ok(tpmRes.summary.rot.staleQuoteNonceViolations > 0);
  assert.ok(tpmRes.summary.rot.commandSequenceDesyncViolations > 0);
  assert.ok(tpmRes.summary.rot.policyAuthorizeUnverifiedViolations > 0);
  assert.ok(tpmRes.summary.rot.handleLeakViolations > 0);
});

test('LSP Hover & CodeActions - provides remediation guidance and QuickFixes for C-SEC-054 and C-SEC-055', () => {
  const hover54 = formatHoverMarkdown({
    ruleId: 'C-SEC-054',
    title: 'Hardware Root-of-Trust SPI/I3C Bus Unencrypted Transfer & Missing Frame Authentication',
    cwe: 'CWE-319',
    owasp: 'A02:2026 - Cryptographic Failures',
    cvss: { score: 9.0, severity: 'CRITICAL' },
    message: 'Unencrypted SPI transfer detected',
  });
  assert.match(hover54, /C-SEC-054/);
  assert.match(hover54, /SPDM/);
  assert.match(hover54, /AES-GCM/);
  assert.match(hover54, /HMAC-SHA256/);

  const hover55 = formatHoverMarkdown({
    ruleId: 'C-SEC-055',
    title: 'TPM 2.0 Command State Desynchronization, Unverified Policy Authorize & Handle Leak',
    cwe: 'CWE-345',
    owasp: 'A04:2026 - Insecure Design',
    cvss: { score: 8.8, severity: 'HIGH' },
    message: 'TPM command state desynchronization detected',
  });
  assert.match(hover55, /C-SEC-055/);
  assert.match(hover55, /Esys_PolicyAuthorize/);
  assert.match(hover55, /Esys_FlushContext/);

  const docUri = 'file:///workspace/rot_firmware.c';
  const busLine = '    spi_sync(spi, &msg);';
  const actions54 = generateCodeActions(
    docUri,
    busLine,
    { start: { line: 0, character: 0 }, end: { line: 0, character: busLine.length } },
    {
      diagnostics: [
        {
          code: 'C-SEC-054',
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: busLine.length } },
        },
      ],
    }
  );
  assert.ok(actions54.length > 0, 'Expected QuickFix for C-SEC-054');
  assert.match(actions54[0].title, /SPDM|HMAC-SHA256|monotonic/i);
  assert.match(actions54[0].edit.changes[docUri][0].newText, /spdm_session_active/);

  const tpmLine = '    Esys_Quote(ectx, ak_handle, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &static_nonce, &inScheme, &pcrSelect, &quoted, &sig);';
  const actions55 = generateCodeActions(
    docUri,
    tpmLine,
    { start: { line: 0, character: 0 }, end: { line: 0, character: tpmLine.length } },
    {
      diagnostics: [
        {
          code: 'C-SEC-055',
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: tpmLine.length } },
        },
      ],
    }
  );
  assert.ok(actions55.length > 0, 'Expected QuickFix for C-SEC-055');
  assert.match(actions55[0].title, /CSPRNG|Esys_PolicyAuthorize|Esys_FlushContext/i);
  assert.match(actions55[0].edit.changes[docUri][0].newText, /Esys_FlushContext/);
});

test('Reporters - formatConsoleReport and formatMarkdownReport include RoT matrices when summary.rot is populated', async () => {
  const busRes = await audit(VULN_BUS_FIXTURE, { sastOnly: true, rot: true });
  const tpmRes = await audit(VULN_TPM_FIXTURE, { sastOnly: true, rot: true });

  const combinedFindings = [...busRes.allFindings, ...tpmRes.allFindings];
  const combinedRotSummary = {
    totalRotViolations: busRes.summary.rot.totalRotViolations + tpmRes.summary.rot.totalRotViolations,
    busInterceptionViolations: busRes.summary.rot.busInterceptionViolations,
    tpmStateViolations: tpmRes.summary.rot.tpmStateViolations,
    unencryptedTransferViolations: busRes.summary.rot.unencryptedTransferViolations,
    missingHmacAuthViolations: busRes.summary.rot.missingHmacAuthViolations,
    commandReplayViolations: busRes.summary.rot.commandReplayViolations,
    physicalTamperViolations: busRes.summary.rot.physicalTamperViolations,
    staleQuoteNonceViolations: tpmRes.summary.rot.staleQuoteNonceViolations,
    commandSequenceDesyncViolations: tpmRes.summary.rot.commandSequenceDesyncViolations,
    policyAuthorizeUnverifiedViolations: tpmRes.summary.rot.policyAuthorizeUnverifiedViolations,
    handleLeakViolations: tpmRes.summary.rot.handleLeakViolations,
    rotProtocol: busRes.summary.rot.rotProtocol,
  };

  const consoleOut = formatConsoleReport(combinedFindings, { rot: combinedRotSummary });
  assert.match(consoleOut, /Hardware Root-of-Trust & TPM 2\.0/);
  assert.match(consoleOut, /Bus Interceptions:/);
  assert.match(consoleOut, /TPM State Desyncs:/);
  assert.match(consoleOut, /\[BUS_CRYPTO: ROT_/);
  assert.match(consoleOut, /\[TPM_STATE: TPM_/);
  assert.match(consoleOut, /C-SEC-054/);
  assert.match(consoleOut, /C-SEC-055/);

  const mdOut = formatMarkdownReport(combinedFindings, { rot: combinedRotSummary });
  assert.match(mdOut, /### Hardware Root-of-Trust SPI\/I3C Bus & TPM Command State Matrix/);
  assert.match(mdOut, /Total Hardware RoT Violations/);
  assert.match(mdOut, /Bus Cryptographic Interceptions \(C-SEC-054\)/);
  assert.match(mdOut, /TPM 2\.0 State Desyncs \(C-SEC-055\)/);
  assert.match(mdOut, /Stale TPM Quote Nonces/);
  assert.match(mdOut, /TPM Handle \/ Context Leaks/);
  assert.match(mdOut, /C-SEC-054/);
  assert.match(mdOut, /C-SEC-055/);
});

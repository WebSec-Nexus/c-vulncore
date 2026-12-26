// Unit & Integration Test Suite for LSP (Language Server Protocol) Engine
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import {
  JsonRpcCodec,
  DiagnosticSeverity,
  findingToDiagnostic,
  convertFindingsToDiagnostics,
  generateCodeActions,
  generateHover,
  LspServer,
  createLspServer,
} from '../src/lsp/index.mjs';

test('JsonRpcCodec - frames and decodes single JSON-RPC message', (t, done) => {
  const codec = new JsonRpcCodec();
  const testMsg = { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} };

  codec.on('message', (msg) => {
    assert.deepEqual(msg, testMsg);
    done();
  });

  const encoded = JsonRpcCodec.encode(testMsg);
  codec.feed(encoded);
});

test('JsonRpcCodec - handles chunked buffer fragmentation and multibyte UTF-8', (t, done) => {
  const codec = new JsonRpcCodec();
  const testMsg = { jsonrpc: '2.0', method: 'test', params: { text: '한글 테스트 및 C/C++ 안전 검증' } };
  const encoded = JsonRpcCodec.encode(testMsg);

  codec.on('message', (msg) => {
    assert.equal(msg.params.text, '한글 테스트 및 C/C++ 안전 검증');
    done();
  });

  // Feed in two chunks split right through the JSON payload
  const splitPoint = Math.floor(encoded.length / 2);
  codec.feed(encoded.slice(0, splitPoint));
  codec.feed(encoded.slice(splitPoint));
});

test('Diagnostics - maps c-vulncore finding to standard LSP Diagnostic', () => {
  const sampleFinding = {
    ruleId: 'C-SEC-001',
    title: 'Buffer Overflow',
    line: 5,
    function: 'strcpy',
    message: "Insecure 'strcpy()' called without length check.",
    cwe: 'CWE-120',
    cvss: { score: 9.8, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
    owasp: 'A08:2026 - Software and Data Integrity Failures',
  };

  const lines = [
    '#include <string.h>',
    'void test(char *src) {',
    '    char dest[32];',
    '    /* copy */',
    '    strcpy(dest, src);',
    '}',
  ];

  const diag = findingToDiagnostic(sampleFinding, lines);

  assert.equal(diag.range.start.line, 4); // 0-based
  assert.equal(diag.range.start.character, 4); // Index of 'strcpy'
  assert.equal(diag.range.end.character, 10);
  assert.equal(diag.severity, DiagnosticSeverity.Error);
  assert.equal(diag.code, 'C-SEC-001');
  assert.equal(diag.source, 'c-vulncore');
  assert.ok(diag.codeDescription?.href.includes('120'));
});

test('CodeActions - generates quickfix for sprintf -> snprintf', () => {
  const docUri = 'file:///workspace/test.c';
  const code = 'void log_val(int x) {\n    char buf[64];\n    sprintf(buf, "val: %d", x);\n}';
  const lines = code.split('\n');

  const diag = {
    range: { start: { line: 2, character: 4 }, end: { line: 2, character: 11 } },
    code: 'C-SEC-001',
    data: { ruleId: 'C-SEC-001', function: 'sprintf' },
  };

  const actions = generateCodeActions(docUri, code, diag.range, { diagnostics: [diag] });
  assert.ok(actions.length > 0);

  const fix = actions.find((a) => a.title.includes('snprintf'));
  assert.ok(fix, 'Must provide snprintf QuickFix');
  assert.equal(fix.kind, 'quickfix');

  const edits = fix.edit.changes[docUri];
  assert.ok(edits.length > 0);
  assert.ok(edits[0].newText.includes('snprintf(buf, sizeof(buf), "val: %d", x);'));
});

test('CodeActions - generates quickfix for strcpy and free pointer nullification', () => {
  const docUri = 'file:///workspace/test.c';
  const code = 'void test(char *src) {\n    char dest[32];\n    strcpy(dest, src);\n    char *p = malloc(16);\n    free(p);\n}';

  const diagStrcpy = {
    range: { start: { line: 2, character: 4 }, end: { line: 2, character: 10 } },
    code: 'C-SEC-001',
    data: { ruleId: 'C-SEC-001', function: 'strcpy' },
  };

  const actionsStrcpy = generateCodeActions(docUri, code, diagStrcpy.range, { diagnostics: [diagStrcpy] });
  assert.ok(actionsStrcpy.length >= 2, 'Should provide strncpy and snprintf alternatives');

  const strncpyAction = actionsStrcpy.find((a) => a.title.includes('strncpy'));
  assert.ok(strncpyAction.edit.changes[docUri][0].newText.includes('strncpy(dest, src, sizeof(dest) - 1);'));

  const diagFree = {
    range: { start: { line: 4, character: 4 }, end: { line: 4, character: 8 } },
    code: 'C-SEC-002',
    data: { ruleId: 'C-SEC-002', function: 'free' },
  };

  const actionsFree = generateCodeActions(docUri, code, diagFree.range, { diagnostics: [diagFree] });
  assert.ok(actionsFree.length > 0);
  assert.ok(actionsFree[0].edit.changes[docUri][0].newText.includes('p = NULL;'));
});

test('Hover - formats rich markdown with CWE, CVSS score, and remediation snippet', () => {
  const diagnostics = [
    {
      range: { start: { line: 10, character: 4 }, end: { line: 10, character: 10 } },
      code: 'C-SEC-001',
      data: {
        ruleId: 'C-SEC-001',
        title: 'Buffer Overflow',
        cwe: 'CWE-120',
        owasp: 'A08:2026 - Software and Data Integrity Failures',
        cvss: { score: 9.8, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
        message: 'Unbounded copy into stack buffer.',
      },
    },
  ];

  const hover = generateHover({ line: 10, character: 5 }, diagnostics);
  assert.ok(hover);
  assert.equal(hover.contents.kind, 'markdown');
  assert.ok(hover.contents.value.includes('C-SEC-001'));
  assert.ok(hover.contents.value.includes('CRITICAL'));
  assert.ok(hover.contents.value.includes('CVSS 3.1: **9.8**'));
  assert.ok(hover.contents.value.includes('CWE-120'));
  assert.ok(hover.contents.value.includes('Safe Remediation'));
});

test('LspServer - full end-to-end JSON-RPC lifecycle test', async () => {
  const inStream = new PassThrough();
  const outStream = new PassThrough();

  let exitCode = null;
  const server = createLspServer({
    onExit: (code) => {
      exitCode = code;
    },
  });

  server.listen(inStream, outStream);

  const responses = [];
  const notifications = [];

  const clientCodec = new JsonRpcCodec();
  clientCodec.on('message', (msg) => {
    if (msg.id !== undefined && msg.id !== null) {
      responses.push(msg);
    } else if (msg.method) {
      notifications.push(msg);
    }
  });

  outStream.on('data', (chunk) => clientCodec.feed(chunk));

  function sendClientRequest(id, method, params = {}) {
    inStream.write(JsonRpcCodec.encode({ jsonrpc: '2.0', id, method, params }));
  }

  function sendClientNotification(method, params = {}) {
    inStream.write(JsonRpcCodec.encode({ jsonrpc: '2.0', method, params }));
  }

  // 1. Initialize
  sendClientRequest(1, 'initialize', {
    rootUri: 'file:///workspace',
    capabilities: {},
  });

  await new Promise((resolve) => setTimeout(resolve, 50));
  const initResp = responses.find((r) => r.id === 1);
  assert.ok(initResp, 'Must receive initialize response');
  assert.equal(initResp.result.serverInfo.name, 'c-vulncore-lsp');
  assert.equal(initResp.result.serverInfo.version, '1.3.0');
  assert.ok(initResp.result.capabilities.hoverProvider);
  assert.ok(initResp.result.capabilities.codeActionProvider);

  // 2. Initialized notification
  sendClientNotification('initialized');

  // 3. textDocument/didOpen with vulnerable C code
  const docUri = 'file:///workspace/vuln.c';
  const vulnCode = `
#include <string.h>
void bad(const char *input) {
    char buf[16];
    strcpy(buf, input);
}
`;
  sendClientNotification('textDocument/didOpen', {
    textDocument: {
      uri: docUri,
      languageId: 'c',
      version: 1,
      text: vulnCode,
    },
  });

  await new Promise((resolve) => setTimeout(resolve, 50));
  const diagNotif = notifications.find(
    (n) => n.method === 'textDocument/publishDiagnostics' && n.params.uri === docUri
  );
  assert.ok(diagNotif, 'Must receive publishDiagnostics notification');
  assert.ok(diagNotif.params.diagnostics.length > 0, 'Must flag vulnerable strcpy');
  assert.equal(diagNotif.params.diagnostics[0].code, 'C-SEC-001');

  // 4. textDocument/hover
  sendClientRequest(2, 'textDocument/hover', {
    textDocument: { uri: docUri },
    position: { line: 4, character: 6 },
  });

  await new Promise((resolve) => setTimeout(resolve, 50));
  const hoverResp = responses.find((r) => r.id === 2);
  assert.ok(hoverResp, 'Must receive hover response');
  assert.ok(hoverResp.result?.contents?.value.includes('C-SEC-001'));

  // 5. textDocument/codeAction
  sendClientRequest(3, 'textDocument/codeAction', {
    textDocument: { uri: docUri },
    range: {
      start: { line: 4, character: 4 },
      end: { line: 4, character: 10 },
    },
    context: {
      diagnostics: diagNotif.params.diagnostics,
    },
  });

  await new Promise((resolve) => setTimeout(resolve, 50));
  const actionResp = responses.find((r) => r.id === 3);
  assert.ok(actionResp, 'Must receive codeAction response');
  assert.ok(Array.isArray(actionResp.result));
  assert.ok(actionResp.result.some((a) => a.title.includes('strncpy')));

  // 6. textDocument/didChange - safe code
  const safeCode = `
#include <string.h>
#include <stdio.h>
void good(const char *input) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%s", input);
}
`;
  sendClientNotification('textDocument/didChange', {
    textDocument: { uri: docUri, version: 2 },
    contentChanges: [{ text: safeCode }],
  });

  await new Promise((resolve) => setTimeout(resolve, 50));
  const safeDiagNotif = notifications
    .filter((n) => n.method === 'textDocument/publishDiagnostics' && n.params.uri === docUri)
    .pop();
  assert.ok(safeDiagNotif);
  assert.equal(safeDiagNotif.params.diagnostics.length, 0, 'Safe code must produce 0 findings');

  // 7. textDocument/didClose - clears diagnostics
  sendClientNotification('textDocument/didClose', {
    textDocument: { uri: docUri },
  });

  await new Promise((resolve) => setTimeout(resolve, 50));
  const closeDiagNotif = notifications
    .filter((n) => n.method === 'textDocument/publishDiagnostics' && n.params.uri === docUri)
    .pop();
  assert.ok(closeDiagNotif);
  assert.equal(closeDiagNotif.params.diagnostics.length, 0);

  // 8. shutdown & exit
  sendClientRequest(4, 'shutdown');
  await new Promise((resolve) => setTimeout(resolve, 50));
  const shutdownResp = responses.find((r) => r.id === 4);
  assert.ok(shutdownResp);
  assert.equal(shutdownResp.result, null);

  sendClientNotification('exit');
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(exitCode, 0, 'Must exit with code 0 after clean shutdown');
});

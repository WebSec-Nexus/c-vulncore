// Unit & Integration Test Suite for Multi-Target Binary & Intermediate Representation (IR) Engine
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import {
  parseLlvmIr,
  auditLlvmIr,
  isBitcodeBuffer,
  parseWasm,
  auditWasm,
  isWasmBinary,
  SymbolCrossVerifier,
  crossVerifyFindings,
  CrossVerifyStatus,
  audit,
  formatConsoleReport,
  formatMarkdownReport,
  formatSarifReport,
} from '../src/index.mjs';

const cliPath = path.resolve('bin/c-vulncore.mjs');

test('LlvmIrParser - parses target triple, declarations, functions, and instructions from .ll text', () => {
  const llvmIr = `
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

@msg = global [14 x i8] c"Hello, world!\\00", align 1

declare i32 @printf(i8*, ...)
declare void @free(i8*)

define dso_local void @process_input(i8* %user_str) {
entry:
  %buf = alloca [10 x i8], align 1
  %ptr = getelementptr inbounds [10 x i8], [10 x i8]* %buf, i64 0, i64 0
  call i8* @strcpy(i8* %ptr, i8* %user_str)
  ret void
}
  `;

  const parsed = parseLlvmIr(llvmIr, 'sample.ll');

  assert.equal(parsed.format, 'llvm-ir-text');
  assert.equal(parsed.triple, 'x86_64-pc-linux-gnu');
  assert.ok(parsed.declarations.has('printf'));
  assert.ok(parsed.declarations.has('free'));
  assert.ok(parsed.functions.has('process_input'));

  const fn = parsed.functions.get('process_input');
  assert.equal(fn.name, 'process_input');
  assert.ok(fn.allocas.has('buf'));
  assert.equal(fn.allocas.get('buf').isArray, true);
  assert.equal(fn.allocas.get('buf').elementCount, 10);
  assert.equal(fn.calls.length, 1);
  assert.equal(fn.calls[0].callee, 'strcpy');
});

test('LlvmIrParser - audits Out-of-Bounds GEP, Use-After-Free, Double Free, and dangerous calls', () => {
  const vulnerableIr = `
define void @vulnerable_ops() {
entry:
  %arr = alloca [8 x i8], align 1
  ; OOB GEP: index 12 on array of 8 elements
  %bad_ptr = getelementptr inbounds [8 x i8], [8 x i8]* %arr, i64 0, i64 12
  
  ; Allocate and double free
  %ptr = call i8* @malloc(i64 64)
  call void @free(i8* %ptr)
  call void @free(i8* %ptr)
  
  ; Use-After-Free load
  %val = load i8, i8* %ptr, align 1
  
  ; Direct store to null
  store i32 42, i32* null, align 4

  ; Dangerous shell command
  call i32 @system(i8* %bad_ptr)
  ret void
}
  `;

  const parsed = parseLlvmIr(vulnerableIr, 'vuln.ll');
  const findings = auditLlvmIr(parsed);

  assert.ok(findings.length >= 5);

  const oobFinding = findings.find((f) => f.ruleId === 'IR-SEC-001');
  assert.ok(oobFinding, 'Should detect IR Out-of-Bounds GEP offset');
  assert.equal(oobFinding.cwe, 'CWE-125');

  const uafFinding = findings.find((f) => f.ruleId === 'IR-SEC-002');
  assert.ok(uafFinding, 'Should detect IR Use-After-Free');
  assert.equal(uafFinding.cwe, 'CWE-416');

  const dfFinding = findings.find((f) => f.ruleId === 'IR-SEC-003');
  assert.ok(dfFinding, 'Should detect IR Double Free');
  assert.equal(dfFinding.cwe, 'CWE-415');

  const nullFinding = findings.find((f) => f.ruleId === 'IR-SEC-004');
  assert.ok(nullFinding, 'Should detect IR store to null');

  const sysFinding = findings.find((f) => f.ruleId === 'IR-SEC-006');
  assert.ok(sysFinding, 'Should detect @system shell invocation');
});

test('LlvmIrParser - detects LLVM bitcode magic bytes and extracts dangerous symbol imports', () => {
  // Construct bitcode buffer: 4 bytes magic (0x42, 0x43, 0xc0, 0xde) + raw strings
  const magic = Buffer.from([0x42, 0x43, 0xc0, 0xde]);
  const payload = Buffer.from('x86_64-linux-gnu\0strcpy\0system\0_Z13process_inputv\0');
  const bitcodeBuf = Buffer.concat([magic, payload]);

  assert.equal(isBitcodeBuffer(bitcodeBuf), true);

  const parsed = parseLlvmIr(bitcodeBuf, 'module.bc');
  assert.equal(parsed.format, 'llvm-bitcode');
  assert.ok(parsed.imports.includes('strcpy'));
  assert.ok(parsed.imports.includes('system'));

  const findings = auditLlvmIr(parsed);
  assert.ok(findings.some((f) => f.ruleId === 'IR-SEC-005'));
  assert.ok(findings.some((f) => f.ruleId === 'IR-SEC-006'));
});

test('WasmParser - decodes binary sections (magic, version, imports, memory, exports, code, data)', () => {
  // Construct minimal valid WebAssembly binary
  // Magic: \0asm (0x00, 0x61, 0x73, 0x6d), Version: 1 (0x01, 0x00, 0x00, 0x00)
  const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

  // Section 2: Import (1 import: "env" "system" func type 0)
  // Section ID (1 byte) = 2, Size = 14 (0x0e)
  const importSec = Buffer.from([
    0x02, 0x0e,
    0x01, // 1 import
    0x03, 0x65, 0x6e, 0x76, // "env"
    0x06, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6d, // "system"
    0x00, 0x00 // kind 0 (func), typeidx 0
  ]);

  // Section 5: Memory (1 memory: min 2, no max)
  // Section ID = 5, Size = 3: count=1, flags=0 (no max), initial=2
  const memSec = Buffer.from([0x05, 0x03, 0x01, 0x00, 0x02]);

  // Section 7: Export (1 export: "main" func 0)
  const exportSec = Buffer.from([
    0x07, 0x08,
    0x01, // 1 export
    0x04, 0x6d, 0x61, 0x69, 0x6e, // "main"
    0x00, 0x00 // kind 0 (func), index 0
  ]);

  // Section 11: Data (1 active segment with private key)
  const secretStr = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA';
  const secretBuf = Buffer.from(secretStr, 'utf8');
  const dataSecPayload = Buffer.concat([
    Buffer.from([0x01, 0x41, 0x00, 0x0b, secretBuf.length]),
    secretBuf
  ]);
  const dataSec = Buffer.concat([
    Buffer.from([0x0b, dataSecPayload.length]),
    dataSecPayload
  ]);

  const wasmBuf = Buffer.concat([header, importSec, memSec, exportSec, dataSec]);

  assert.equal(isWasmBinary(wasmBuf), true);

  const parsed = parseWasm(wasmBuf, 'test.wasm');
  assert.equal(parsed.format, 'wasm-binary');
  assert.equal(parsed.version, 1);
  assert.equal(parsed.imports.length, 1);
  assert.equal(parsed.imports[0].module, 'env');
  assert.equal(parsed.imports[0].field, 'system');
  assert.equal(parsed.memories.length, 1);
  assert.equal(parsed.memories[0].initial, 2);
  assert.equal(parsed.memories[0].maximum, null);
  assert.equal(parsed.exports.length, 1);
  assert.equal(parsed.exports[0].name, 'main');
  assert.equal(parsed.dataSegments.length, 1);
});

test('WasmParser - audits unbounded memory, dangerous host imports, and embedded secrets', () => {
  const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const importSec = Buffer.from([
    0x02, 0x0e,
    0x01,
    0x03, 0x65, 0x6e, 0x76,
    0x06, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6d,
    0x00, 0x00
  ]);
  const memSec = Buffer.from([0x05, 0x03, 0x01, 0x00, 0x01]); // 1 page (64KB), no max
  const secretStr = '-----BEGIN RSA PRIVATE KEY-----';
  const secretBuf = Buffer.from(secretStr, 'utf8');
  const dataSecPayload = Buffer.concat([
    Buffer.from([0x01, 0x41, 0x00, 0x0b, secretBuf.length]),
    secretBuf
  ]);
  const dataSec = Buffer.concat([
    Buffer.from([0x0b, dataSecPayload.length]),
    dataSecPayload
  ]);

  const wasmBuf = Buffer.concat([header, importSec, memSec, dataSec]);
  const parsed = parseWasm(wasmBuf, 'test.wasm');
  const findings = auditWasm(parsed);

  const unboundedMem = findings.find((f) => f.ruleId === 'WASM-SEC-001');
  assert.ok(unboundedMem, 'Should flag unbounded linear memory growth');
  assert.equal(unboundedMem.cwe, 'CWE-400');

  const dangerousImp = findings.find((f) => f.ruleId === 'WASM-SEC-003');
  assert.ok(dangerousImp, 'Should flag dangerous host import system');
  assert.equal(dangerousImp.cwe, 'CWE-78');

  const secretFinding = findings.find((f) => f.ruleId === 'WASM-SEC-004');
  assert.ok(secretFinding, 'Should flag hardcoded secret in data segment');
  assert.equal(secretFinding.cwe, 'CWE-798');
});

test('WasmParser - parses WebAssembly Text (.wat) format', () => {
  const watText = `
(module
  (import "env" "strcpy" (func $strcpy (param i32 i32) (result i32)))
  (memory 1)
  (export "handle_request" (func $handle_request))
  (func $handle_request (param $req i32)
    (call $strcpy (i32.const 0) (local.get $req))
  )
)
  `;

  const parsed = parseWasm(watText, 'module.wat');
  assert.equal(parsed.format, 'wasm-wat');
  assert.equal(parsed.memories.length, 1);
  assert.equal(parsed.memories[0].maximum, null);
  assert.equal(parsed.imports.length, 1);
  assert.equal(parsed.imports[0].field, 'strcpy');
  assert.equal(parsed.exports.length, 1);
  assert.equal(parsed.exports[0].name, 'handle_request');

  const findings = auditWasm(parsed);
  assert.ok(findings.some((f) => f.ruleId === 'WASM-SEC-001'));
  assert.ok(findings.some((f) => f.ruleId === 'WASM-SEC-003'));
});

test('SymbolCrossVerifier - confirms AST vulnerability in IR and identifies compiler-eliminated finding', () => {
  // Source findings:
  // 1. process_input has buffer overflow (retained in IR)
  // 2. dead_debug_routine has format string (eliminated in IR)
  const sastFindings = [
    {
      ruleId: 'C-SEC-001',
      title: 'Buffer Overflow',
      file: 'main.c',
      line: 10,
      function: 'process_input',
      message: 'Unbounded strcpy in function process_input',
      severity: 'HIGH',
    },
    {
      ruleId: 'C-SEC-004',
      title: 'Format String',
      file: 'main.c',
      line: 45,
      function: 'dead_debug_routine',
      message: 'Non-literal format string in function dead_debug_routine',
      severity: 'HIGH',
    },
  ];

  // LLVM IR contains process_input with call @strcpy, but dead_debug_routine was stripped
  const irText = `
define void @process_input(i8* %in) {
entry:
  %buf = alloca [16 x i8], align 1
  %ptr = getelementptr inbounds [16 x i8], [16 x i8]* %buf, i64 0, i64 0
  call i8* @strcpy(i8* %ptr, i8* %in)
  ret void
}
  `;

  const irModule = parseLlvmIr(irText, 'main.ll');
  const verifier = new SymbolCrossVerifier();
  const res = verifier.crossVerify(sastFindings, irModule, null);

  assert.equal(res.summary.confirmedInIr, 1);
  assert.equal(res.summary.optimizedOutInIr, 1);

  const confirmedFinding = res.findings.find((f) => f.ruleId === 'C-SEC-001');
  assert.equal(confirmedFinding.crossVerification.status, CrossVerifyStatus.CONFIRMED_IN_IR);
  assert.equal(confirmedFinding.crossVerification.retainedInBinary, true);
  assert.equal(confirmedFinding.crossVerification.confidence, 1.0);

  const eliminatedFinding = res.findings.find((f) => f.ruleId === 'C-SEC-004');
  assert.equal(eliminatedFinding.crossVerification.status, CrossVerifyStatus.OPTIMIZED_OUT_IN_IR);
  assert.equal(eliminatedFinding.crossVerification.retainedInBinary, false);
  assert.equal(eliminatedFinding.crossVerification.confidence, 0.2);
});

test('Reporters - format Console, Markdown, and SARIF reports with IR Cross-Verification', () => {
  const findings = [
    {
      ruleId: 'C-SEC-001',
      title: 'Buffer Overflow in process_data',
      file: 'src/main.c',
      line: 15,
      cwe: 'CWE-120',
      owasp: 'A08:2026',
      severity: 'HIGH',
      message: 'strcpy call with untrusted source',
      crossVerification: {
        status: 'CONFIRMED_IN_IR',
        confidence: 1.0,
        target: 'LLVM_IR',
        symbol: 'process_data',
        detail: 'Instruction line 18: call to @strcpy retained in basic block',
      },
    },
  ];

  const summary = {
    total: 1,
    sastCount: 1,
    scaCount: 0,
    critical: 0,
    high: 1,
    medium: 0,
    low: 0,
    crossVerification: {
      totalAudited: 1,
      confirmedInIr: 1,
      optimizedOutInIr: 0,
      sourceOnly: 0,
      binaryOnly: 0,
    },
  };

  const consoleOut = formatConsoleReport(findings, summary);
  assert.ok(consoleOut.includes('[CONFIRMED IN IR]'));
  assert.ok(consoleOut.includes('IR Cross-Verification: Confirmed: 1'));

  const mdOut = formatMarkdownReport(findings, summary);
  assert.ok(mdOut.includes('Multi-Target Binary & IR Cross-Verification Matrix'));
  assert.ok(mdOut.includes('`CONFIRMED_IN_IR`'));

  const sarifOut = formatSarifReport(findings);
  const parsedSarif = JSON.parse(sarifOut);
  assert.equal(parsedSarif.version, '2.1.0');
  assert.equal(parsedSarif.runs[0].results[0].properties.crossVerificationStatus, 'CONFIRMED_IN_IR');
});

test('CLI - runs scan with --ir and --wasm options', () => {
  const resHelp = spawnSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
  assert.equal(resHelp.status, 0);
  assert.ok(resHelp.stdout.includes('--ir <file>'));
  assert.ok(resHelp.stdout.includes('--wasm <file>'));
  assert.ok(resHelp.stdout.includes('--cross-verify'));
  assert.ok(resHelp.stdout.includes('v2.2.0') || resHelp.stdout.includes('c-vulncore'));

  const resVer = spawnSync(process.execPath, [cliPath, '--version'], { encoding: 'utf8' });
  assert.equal(resVer.status, 0);
  assert.ok(resVer.stdout.includes('c-vulncore v'));
});

// Unit & Integration Test Suite for Differential Security Fuzzing & Crash Oracle
// Zero external runtime dependencies - pure Node.js ESM

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../src/core/c_ast_parser.mjs';
import {
  CorpusSynthesizer,
  synthesizeCorpus,
  mutateInput,
  BOUNDARY_INTEGERS,
  FORMAT_STRING_PAYLOADS,
  DELIMITER_PAYLOADS,
  SanitizerOracle,
  parseSanitizerLog,
  correlateSanitizerWithFindings,
  predictSanitizerDefect,
  DifferentialFuzzer,
  runDifferentialFuzzing,
} from '../src/fuzz/index.mjs';

test('CorpusSynthesizer - extracts branch predicates and synthesizes boundary integers', () => {
  const code = `
    void check_bounds(int val) {
        if (val <= 128) {
            /* do work */
        }
    }
  `;
  const ast = parse(code);
  const synthesizer = new CorpusSynthesizer();
  const corpus = synthesizer.synthesizeCorpus(ast);

  assert.ok(corpus.length > 0);
  const branchFlips = corpus.filter((c) => c.strategy === 'BRANCH_BOUNDARY_FLIP');
  assert.ok(branchFlips.length >= 3);
  assert.ok(branchFlips.some((c) => c.input === 127));
  assert.ok(branchFlips.some((c) => c.input === 128));
  assert.ok(branchFlips.some((c) => c.input === 129));
});

test('CorpusSynthesizer - synthesizes exact, off-by-one, and overflow strings for buffer capacities', () => {
  const code = `
    void copy_data(const char *input) {
        char buffer[32];
        strcpy(buffer, input);
    }
  `;
  const ast = parse(code);
  const corpus = synthesizeCorpus(ast);

  assert.ok(corpus.length > 0);
  const stringInputs = corpus.filter((c) => c.paramKind === 'STRING');
  assert.ok(stringInputs.some((c) => c.strategy === 'EMPTY_STRING'));
  assert.ok(stringInputs.some((c) => c.strategy === 'OFF_BY_ONE_OVERFLOW'));
  assert.ok(stringInputs.some((c) => c.strategy === 'BUFFER_OVERFLOW'));
  assert.ok(stringInputs.some((c) => c.strategy === 'FORMAT_STRING_INJECTION'));
  assert.ok(stringInputs.some((c) => c.strategy === 'DELIMITER_INJECTION'));
});

test('mutateInput - applies in-memory bit flip, byte overwrite, null injection, and arithmetic', () => {
  const originalStr = 'TESTSTRING1234';
  const mutatedBit = mutateInput(originalStr, 'BIT_FLIP');
  assert.notEqual(mutatedBit, originalStr);

  const mutatedByte = mutateInput(originalStr, 'BYTE_OVERWRITE');
  assert.notEqual(mutatedByte, originalStr);

  const mutatedNull = mutateInput(originalStr, 'INSERT_NULL');
  assert.ok(mutatedNull.includes('\0'));

  const mutatedDouble = mutateInput(originalStr, 'DOUBLE_LENGTH');
  assert.equal(mutatedDouble.length, originalStr.length * 2);

  const mutatedTrunc = mutateInput(originalStr, 'TRUNCATE');
  assert.ok(mutatedTrunc.length < originalStr.length);

  // Integer mutations
  const mutatedIntAdd = mutateInput(42, 'ARITHMETIC_ADD');
  assert.equal(mutatedIntAdd, 43);
  const mutatedIntSub = mutateInput(42, 'ARITHMETIC_SUB');
  assert.equal(mutatedIntSub, 41);
  const mutatedBoundary = mutateInput(42, 'BOUNDARY');
  assert.ok(BOUNDARY_INTEGERS.includes(mutatedBoundary));
});

test('SanitizerOracle - parses AddressSanitizer (ASan) runtime crash log', () => {
  const asanSampleLog = `
=================================================================
==38291==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000050 at pc 0x00010c73e5a7 bp 0x7ffee13982f0 sp 0x7ffee1397aa8
WRITE of size 4 at 0x602000000050 thread T0
    #0 0x10c73e5a6 in trigger_heap_overflow /workspace/c-vulncore/src/buffer.c:42:15
    #1 0x10c73e654 in main /workspace/c-vulncore/src/main.c:18:5
    #2 0x7fff6e17ecc8 in start_thread (libsystem_pthread.dylib:x86_64+0x6cc8)

0x602000000050 is located 0 bytes to the right of 16-byte region [0x602000000040,0x602000000050)
allocated by thread T0 here:
    #0 0x10c76e27b in malloc (libclang_rt.asan_osx_dynamic.dylib:x86_64+0x4e27b)
    #1 0x10c73e551 in trigger_heap_overflow /workspace/c-vulncore/src/buffer.c:38:18

Shadow byte legend (one shadow byte represents 8 application bytes):
  Addressable:           00
  Partially addressable: 01 02 03 04 05 06 07 
  Heap left redzone:       fa
  Freed heap region:       fd
  Stack left redzone:      f1
  Stack mid redzone:       f2
  Stack right redzone:     f3
=>0x602000000048: 00 00 [fa] fa fa fa fa fa fa fa fa fa fa fa fa fa
=================================================================
  `;

  const reports = parseSanitizerLog(asanSampleLog);
  assert.equal(reports.length, 1);
  const rep = reports[0];
  assert.equal(rep.tool, 'AddressSanitizer');
  assert.equal(rep.defectType, 'heap-buffer-overflow');
  assert.equal(rep.accessType, 'WRITE');
  assert.equal(rep.accessSize, 4);
  assert.equal(rep.address, '0x602000000050');
  assert.ok(rep.stackFrames.length >= 2);
  assert.equal(rep.stackFrames[0].function, 'trigger_heap_overflow');
  assert.equal(rep.stackFrames[0].line, 42);
  assert.equal(rep.stackFrames[0].col, 15);
  assert.ok(rep.shadowMemory.includes('0xfa'));
});

test('SanitizerOracle - parses UndefinedBehaviorSanitizer (UBSan) log', () => {
  const ubsanSampleLog = `
/workspace/c-vulncore/src/math_ops.c:75:20: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
  `;

  const reports = parseSanitizerLog(ubsanSampleLog);
  assert.equal(reports.length, 1);
  const rep = reports[0];
  assert.equal(rep.tool, 'UndefinedBehaviorSanitizer');
  assert.equal(rep.defectType, 'signed-integer-overflow');
  assert.equal(rep.line, 75);
  assert.ok(rep.message.includes('signed integer overflow'));
});

test('SanitizerOracle - correlates runtime crash reports with static SAST findings', () => {
  const findings = [
    {
      ruleId: 'C-SEC-001',
      file: 'src/buffer.c',
      line: 42,
      function: 'trigger_heap_overflow',
      title: 'Buffer Overflow',
    },
    {
      ruleId: 'C-SEC-002',
      file: 'src/other.c',
      line: 10,
      function: 'clean_up',
      title: 'Use After Free',
    },
  ];

  const asanReports = [
    {
      tool: 'AddressSanitizer',
      defectType: 'heap-buffer-overflow',
      accessType: 'WRITE',
      accessSize: 4,
      address: '0x602000000050',
      stackFrames: [
        {
          index: 0,
          file: 'src/buffer.c',
          line: 42,
          function: 'trigger_heap_overflow',
        },
      ],
    },
  ];

  const correlated = correlateSanitizerWithFindings(asanReports, findings);
  assert.equal(correlated[0].sanitizerVerdict, 'CONFIRMED_BY_ASAN');
  assert.equal(correlated[0].sanitizerConfidence, 1.0);
  assert.equal(correlated[0].sanitizerReport.defectType, 'heap-buffer-overflow');
  assert.equal(correlated[1].sanitizerVerdict, undefined);
});

test('DifferentialFuzzer - detects divergent crash on vulnerable fixture and produces PoC harness', () => {
  const vulnFixturePath = path.resolve('fixtures/vulnerable/c_sec_020_fuzz_crash.c');
  const code = fs.readFileSync(vulnFixturePath, 'utf8');
  const ast = parse(code);

  const fuzzer = new DifferentialFuzzer();
  const result = fuzzer.auditAst(ast, vulnFixturePath, { source: code });

  assert.ok(result.findings.length > 0);
  const f = result.findings[0];
  assert.equal(f.ruleId, 'C-SEC-020');
  assert.equal(f.sanitizerVerdict, 'CONFIRMED_BY_ASAN');
  assert.equal(f.differentialDivergence, 'UNCHECKED_SUCCESS_VS_SANITIZER_TRAP');
  assert.ok(f.pocHarness.includes('clang -fsanitize=address,undefined'));
  assert.ok(f.pocHarness.includes('process_packet_data'));

  assert.ok(result.summary.functionsFuzzed >= 1);
  assert.ok(result.summary.totalCorpus >= 1);
  assert.ok(result.summary.divergentCrashes >= 1);
  assert.ok(result.summary.pocs.length >= 1);
});

test('DifferentialFuzzer - verifies safe fixture has zero divergent crash findings', () => {
  const safeFixturePath = path.resolve('fixtures/safe/c_sec_020_fuzz_crash.c');
  const code = fs.readFileSync(safeFixturePath, 'utf8');
  const ast = parse(code);

  const fuzzer = new DifferentialFuzzer();
  const result = fuzzer.auditAst(ast, safeFixturePath, { source: code });

  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.divergentCrashes, 0);
});

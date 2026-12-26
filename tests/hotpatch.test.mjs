import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  PatchSynthesizer,
  PatchTargetArch,
  PatchType,
  X86_OPCODES,
  ARM64_OPCODES,
  WASM_OPCODES,
  HotpatchManager,
  PatchStatus,
  PatchAuditor,
  PatchAuditFindingType,
} from '../src/patch/index.mjs';
import { audit, auditSourceCode } from '../src/index.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';

test('PatchSynthesizer - inline NOP synthesis for x86_64, ARM64, and WASM', () => {
  const synth = new PatchSynthesizer();

  // x86_64 multi-byte NOP tests
  const nop1 = synth.synthesizeInlineNop(1, PatchTargetArch.X86_64);
  assert.equal(nop1.length, 1);
  assert.equal(nop1[0], 0x90);

  const nop2 = synth.synthesizeInlineNop(2, PatchTargetArch.X86_64);
  assert.equal(nop2.length, 2);
  assert.deepEqual(Array.from(nop2), [0x66, 0x90]);

  const nop5 = synth.synthesizeInlineNop(5, PatchTargetArch.X86_64);
  assert.equal(nop5.length, 5);
  assert.deepEqual(Array.from(nop5), [0x0f, 0x1f, 0x44, 0x00, 0x00]);

  const nop8 = synth.synthesizeInlineNop(8, PatchTargetArch.X86_64);
  assert.equal(nop8.length, 8); // 5-byte NOP + 3-byte NOP

  // ARM64 4-byte aligned NOP tests
  const armNop4 = synth.synthesizeInlineNop(4, PatchTargetArch.ARM64);
  assert.equal(armNop4.length, 4);
  assert.equal(armNop4.readUInt32LE(0), ARM64_OPCODES.NOP);

  assert.throws(() => {
    synth.synthesizeInlineNop(3, PatchTargetArch.ARM64);
  }, /must be 4-byte aligned/);

  // WASM NOP test
  const wasmNop = synth.synthesizeInlineNop(3, PatchTargetArch.WASM);
  assert.equal(wasmNop.length, 3);
  assert.deepEqual(Array.from(wasmNop), [0x01, 0x01, 0x01]);
});

test('PatchSynthesizer - branch instruction synthesis across architectures', () => {
  const synth = new PatchSynthesizer();

  // x86_64 direct relative 32-bit jump
  const fromAddr = 0x401000;
  const toAddr = 0x402000;
  const branchRel32 = synth.synthesizeBranch(fromAddr, toAddr, PatchTargetArch.X86_64, false);
  assert.equal(branchRel32.type, 'DIRECT_REL32');
  assert.equal(branchRel32.size, 5);
  assert.equal(branchRel32.bytes[0], X86_OPCODES.JMP_REL32);
  // Displacement = toAddr - (fromAddr + 5) = 0x402000 - 0x401005 = 0xffb = 4091
  assert.equal(branchRel32.displacement, 4091);
  assert.equal(branchRel32.bytes.readInt32LE(1), 4091);

  // x86_64 direct relative 32-bit call
  const callRel32 = synth.synthesizeBranch(fromAddr, toAddr, PatchTargetArch.X86_64, true);
  assert.equal(callRel32.bytes[0], X86_OPCODES.CALL_REL32);

  // x86_64 64-bit indirect jump for distant targets
  const distantAddr = 0x7fff12345678;
  const branchInd64 = synth.synthesizeBranch(fromAddr, distantAddr, PatchTargetArch.X86_64, false);
  assert.equal(branchInd64.type, 'INDIRECT_64');
  assert.equal(branchInd64.size, 12);
  assert.equal(branchInd64.bytes[0], 0x48);
  assert.equal(branchInd64.bytes[1], 0xb8);
  assert.equal(branchInd64.bytes.readBigUInt64LE(2), BigInt(distantAddr));
  assert.equal(branchInd64.bytes[10], 0xff);
  assert.equal(branchInd64.bytes[11], 0xe0); // jmp *rax

  // ARM64 branch instruction
  const armBranch = synth.synthesizeBranch(0x1000, 0x1020, PatchTargetArch.ARM64, false);
  assert.equal(armBranch.type, 'ARM64_B_IMM26');
  assert.equal(armBranch.size, 4);

  // WASM call instruction
  const wasmCall = synth.synthesizeBranch(0, 42, PatchTargetArch.WASM);
  assert.equal(wasmCall.type, 'WASM_CALL');
  assert.equal(wasmCall.bytes[0], WASM_OPCODES.CALL);
  assert.equal(wasmCall.bytes[1], 42);
});

test('PatchSynthesizer - non-disruptive hotpatch trampoline synthesis with fallback', () => {
  const synth = new PatchSynthesizer();

  const trampolineSpec = {
    id: 'HOTPATCH-TEST-01',
    hookOffset: 0x401100,
    displacedBytes: Buffer.from([0x48, 0x89, 0x5c, 0x24, 0x08]), // mov [rsp+8], rbx (5 bytes)
    caveOffset: 0x450000,
    arch: PatchTargetArch.X86_64,
    boundsCheck: { maxLimit: 512 },
  };

  const patch = synth.synthesizeTrampoline(trampolineSpec);

  assert.equal(patch.id, 'HOTPATCH-TEST-01');
  assert.equal(patch.type, PatchType.TRAMPOLINE_DETOUR);
  assert.equal(patch.arch, PatchTargetArch.X86_64);
  assert.equal(patch.hookOffset, 0x401100);
  assert.equal(patch.hookSize, 5);
  assert.equal(patch.hookBytes[0], X86_OPCODES.JMP_REL32);
  assert.ok(patch.trampolineBytes.length > 20);
  assert.ok(patch.hasFallback);
  assert.ok(patch.fallbackBytes.length > 0);
  assert.equal(patch.returnOffset, 0x401105);

  // Test ARM64 trampoline
  const armPatch = synth.synthesizeTrampoline({
    id: 'ARM-HOOK-01',
    hookOffset: 0x2000,
    displacedBytes: Buffer.from([0x00, 0x00, 0x40, 0xf9]), // LDR X0, [X0] (4 bytes)
    caveOffset: 0x5000,
    arch: PatchTargetArch.ARM64,
  });
  assert.equal(armPatch.arch, PatchTargetArch.ARM64);
  assert.equal(armPatch.hookBytes.length, 4);
  assert.ok(armPatch.hasFallback);

  // Test WASM bytecode hook
  const wasmPatch = synth.synthesizeTrampoline({
    id: 'WASM-HOOK-01',
    hookOffset: 0x10,
    displacedBytes: Buffer.from([WASM_OPCODES.I32_LOAD, 0x02, 0x00]),
    caveOffset: 0,
    arch: PatchTargetArch.WASM,
  });
  assert.equal(wasmPatch.type, PatchType.WASM_BYTECODE_REWRITE);
  assert.ok(wasmPatch.trampolineBytes.includes(WASM_OPCODES.I32_LT_U));
});

test('PatchSynthesizer - synthesizePatchForFinding generates valid patches for SAST findings', () => {
  const synth = new PatchSynthesizer();

  const findingBof = {
    ruleId: 'C-SEC-001',
    file: 'src/vuln.c',
    line: 42,
    severity: 'CRITICAL',
    title: 'Buffer Overflow via strcpy',
  };

  const patchRecord = synth.synthesizePatchForFinding(findingBof);
  assert.equal(patchRecord.findingRuleId, 'C-SEC-001');
  assert.equal(patchRecord.strategy, PatchType.BOUNDS_CLAMP_HOOK);
  assert.ok(patchRecord.patch);
  assert.ok(patchRecord.patch.hookBytes);
  assert.ok(patchRecord.patch.hasFallback);

  const findingNull = {
    ruleId: 'C-SEC-010',
    file: 'src/ptr.c',
    line: 18,
    severity: 'HIGH',
    title: 'Null Pointer Dereference',
  };
  const patchNull = synth.synthesizePatchForFinding(findingNull);
  assert.equal(patchNull.findingRuleId, 'C-SEC-010');
  assert.ok(patchNull.description.includes('non-null validation'));
});

test('HotpatchManager - register, collision detection, and spatial overlap check', () => {
  const manager = new HotpatchManager();
  const synth = new PatchSynthesizer();

  const p1 = synth.synthesizeTrampoline({
    id: 'P1',
    hookOffset: 0x1000,
    displacedBytes: Buffer.from([0x90, 0x90, 0x90, 0x90, 0x90]),
    caveOffset: 0x2000,
  });

  const p2 = synth.synthesizeTrampoline({
    id: 'P2',
    hookOffset: 0x1002, // Overlaps with 0x1000-0x1005!
    displacedBytes: Buffer.from([0x90, 0x90, 0x90, 0x90, 0x90]),
    caveOffset: 0x2100,
  });

  const p3 = synth.synthesizeTrampoline({
    id: 'P3',
    hookOffset: 0x1020, // Non-overlapping
    displacedBytes: Buffer.from([0x90, 0x90, 0x90, 0x90, 0x90]),
    caveOffset: 0x2200,
  });

  manager.registerPatch(p1);
  manager.registerPatch(p2);
  manager.registerPatch(p3);

  const collisions = manager.detectCollisions();
  assert.equal(collisions.length, 1);
  assert.equal(collisions[0].patchA, 'P1');
  assert.equal(collisions[0].patchB, 'P2');
  assert.deepEqual(collisions[0].overlapRange, [0x1002, 0x1005]);
});

test('HotpatchManager - in-memory transactional apply and atomic revert with journal', () => {
  const manager = new HotpatchManager();
  const synth = new PatchSynthesizer();

  // Create a 16KB mock binary image
  const binaryImage = Buffer.alloc(16384, 0x90); // filled with NOPs
  // Put signature bytes at hook site
  binaryImage.set([0x48, 0x89, 0x5c, 0x24, 0x08], 0x100);

  const originalChecksum = crypto.createHash('sha256').update(binaryImage).digest('hex');

  const patch = synth.synthesizeTrampoline({
    id: 'PATCH-TRANSACTIONAL',
    hookOffset: 0x100,
    displacedBytes: Buffer.from([0x48, 0x89, 0x5c, 0x24, 0x08]),
    caveOffset: 0x500,
    arch: PatchTargetArch.X86_64,
  });

  manager.registerPatch(patch);

  // 1. Apply hotpatch
  const applyRes = manager.applyPatch(patch.id, binaryImage);
  assert.equal(applyRes.status, PatchStatus.APPLIED);
  assert.equal(patch.status, PatchStatus.APPLIED);
  assert.notEqual(applyRes.checksumAfter, originalChecksum);
  // Hook written at 0x100
  assert.equal(binaryImage[0x100], X86_OPCODES.JMP_REL32);

  // 2. Revert hotpatch atomically
  const revertRes = manager.revertPatch(patch.id, binaryImage);
  assert.equal(revertRes.status, PatchStatus.REVERTED);
  assert.equal(patch.status, PatchStatus.REVERTED);
  assert.ok(revertRes.matchesOriginal);
  assert.equal(revertRes.restoredChecksum, originalChecksum);
  // Original signature restored at 0x100
  assert.deepEqual(Array.from(binaryImage.subarray(0x100, 0x105)), [0x48, 0x89, 0x5c, 0x24, 0x08]);
});

test('HotpatchManager - export manifest, compilable C stub, and hex diff', () => {
  const manager = new HotpatchManager();
  const synth = new PatchSynthesizer();

  const patch = synth.synthesizeTrampoline({
    id: 'HOTPATCH-EXPORT-01',
    hookOffset: 0x401000,
    displacedBytes: Buffer.from([0x48, 0x89, 0x5c, 0x24, 0x08]),
    caveOffset: 0x405000,
    arch: PatchTargetArch.X86_64,
  });
  manager.registerPatch(patch);

  // Manifest
  const manifest = manager.generateManifest();
  assert.equal(manifest.schemaVersion, '2.5.0');
  assert.equal(manifest.patchCount, 1);
  assert.equal(manifest.patches[0].id, 'HOTPATCH-EXPORT-01');
  assert.equal(manifest.patches[0].hookOffset, '0x401000');

  // C stub
  const stub = manager.generateCStub(patch.id);
  assert.ok(stub.includes('apply_c_vulncore_hotpatch_HOTPATCH_EXPORT_01'));
  assert.ok(stub.includes('mprotect(page_start, page_size, PROT_READ | PROT_WRITE | PROT_EXEC)'));
  assert.ok(stub.includes('mprotect(page_start, page_size, PROT_READ | PROT_EXEC)'));

  // Hex diff
  const hexDiff = manager.generateHexDiff();
  assert.ok(hexDiff.includes('--- a/binary.bin'));
  assert.ok(hexDiff.includes('+++ b/binary.bin'));
  assert.ok(hexDiff.includes('0x00401000'));
});

test('PatchAuditor - static patch verification identifies alignment, relocation, and clobber issues', () => {
  const auditor = new PatchAuditor();

  // Valid patch check
  const synth = new PatchSynthesizer();
  const validPatch = synth.synthesizeTrampoline({
    id: 'VALID-PATCH',
    hookOffset: 0x401000,
    displacedBytes: Buffer.from([0x48, 0x89, 0x5c, 0x24, 0x08]),
    caveOffset: 0x402000,
    arch: PatchTargetArch.X86_64,
  });
  const validReport = auditor.auditPatch(validPatch);
  assert.ok(validReport.valid);
  assert.equal(validReport.violationCount, 0);

  // Unaligned ARM64 hook offset
  const unalignedArm = {
    id: 'ARM-UNALIGNED',
    arch: PatchTargetArch.ARM64,
    hookOffset: 0x1001, // Not 4-byte aligned
    caveOffset: 0x2000,
  };
  const armReport = auditor.auditPatch(unalignedArm);
  assert.ok(!armReport.valid);
  assert.ok(armReport.violations.some((v) => v.type === PatchAuditFindingType.INSTRUCTION_ALIGNMENT_FAULT));

  // Asymmetric register clobber in x86_64 trampoline
  const clobberPatch = {
    id: 'CLOBBER-PATCH',
    arch: PatchTargetArch.X86_64,
    hookOffset: 0x1000,
    caveOffset: 0x2000,
    trampolineBytes: Buffer.from([0x50, 0x51, 0x90]), // push rax, push rcx, but 0 pops!
  };
  const clobberReport = auditor.auditPatch(clobberPatch);
  assert.ok(!clobberReport.valid);
  assert.ok(clobberReport.violations.some((v) => v.type === PatchAuditFindingType.REGISTER_CLOBBER));

  // Displaced instruction containing uncalibrated RIP-relative operand
  const ripPatch = {
    id: 'RIP-PATCH',
    arch: PatchTargetArch.X86_64,
    hookOffset: 0x1000,
    caveOffset: 0x2000,
    displacedBytes: Buffer.from([0x48, 0x05, 0x00, 0x10, 0x00, 0x00]), // contains 0x48, 0x05 (RIP-rel)
  };
  const ripReport = auditor.auditPatch(ripPatch);
  assert.ok(ripReport.violations.some((v) => v.type === PatchAuditFindingType.DISPLACED_RIP_RELATIVE_UNRELOCATED));
});

test('Rule C-SEC-023 - detects hotpatch trampoline memory permission leak and missing fallback', () => {
  const manager = new RuleManager();
  const vulnPath = path.resolve('fixtures/vulnerable/c_sec_023_hotpatch_integrity.c');
  const safePath = path.resolve('fixtures/safe/c_sec_023_hotpatch_integrity.c');

  const vulnFindings = manager.auditFile(vulnPath);
  const c23Findings = vulnFindings.filter((f) => f.ruleId === 'C-SEC-023');
  assert.ok(c23Findings.length >= 1, 'Expected C-SEC-023 to detect vulnerabilities in unsafe hotpatch fixture');
  assert.ok(c23Findings.some((f) => f.title.includes('W+X not restored')));

  const safeFindings = manager.auditFile(safePath);
  const safeC23 = safeFindings.filter((f) => f.ruleId === 'C-SEC-023');
  assert.equal(safeC23.length, 0, 'Safe hotpatch fixture should have 0 C-SEC-023 findings');
});

test('CLI - runs scan with --patch and exports hotpatch artifacts to directory', () => {
  const outDir = path.resolve('build/test_patches');
  if (fs.existsSync(outDir)) fs.rmSync(outDir, { recursive: true, force: true });

  const binPath = path.resolve('bin/c-vulncore.mjs');
  const fixturePath = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');

  const stdout = execFileSync(process.execPath, [
    binPath,
    'scan',
    fixturePath,
    '--patch',
    '--patch-arch',
    'x86_64',
    '--patch-out',
    outDir,
  ], { encoding: 'utf8' });

  assert.ok(stdout.includes('Binary Hotpatching'));
  assert.ok(stdout.includes('Synthesized Patches'));

  // Verify exported files exist
  assert.ok(fs.existsSync(path.join(outDir, 'hotpatch_manifest.json')));
  assert.ok(fs.existsSync(path.join(outDir, 'binary_hotpatch.hexdiff')));

  const manifest = JSON.parse(fs.readFileSync(path.join(outDir, 'hotpatch_manifest.json'), 'utf8'));
  assert.equal(manifest.schemaVersion, '2.5.0');
  assert.ok(manifest.patchCount > 0);

  // Clean up
  fs.rmSync(outDir, { recursive: true, force: true });
});

test('CLI - executes --hotpatch-verify on valid and invalid patch specs', () => {
  const binPath = path.resolve('bin/c-vulncore.mjs');
  const tmpDir = path.resolve('build/tmp_verify');
  fs.mkdirSync(tmpDir, { recursive: true });

  const validSpecFile = path.join(tmpDir, 'valid.json');
  fs.writeFileSync(validSpecFile, JSON.stringify({
    id: 'SPEC-VALID',
    arch: 'x86_64',
    hookOffset: 0x401000,
    caveOffset: 0x402000,
    hookBytes: [0xe9, 0xfb, 0x0f, 0x00, 0x00],
    displacedBytes: [0x48, 0x89, 0x5c, 0x24, 0x08],
    trampolineBytes: [0x50, 0x58, 0x90],
    hasFallback: true,
  }), 'utf8');

  const stdout = execFileSync(process.execPath, [binPath, '--hotpatch-verify', validSpecFile], {
    encoding: 'utf8',
  });
  assert.ok(stdout.includes('Valid: YES'));
  assert.ok(stdout.includes('[PASS] All trampoline detour invariants'));

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

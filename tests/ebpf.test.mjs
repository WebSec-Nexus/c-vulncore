import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {
  decodeInstruction,
  disassembleInstruction,
  EbpfBytecodeVerifier,
  EbpfRegisterType,
  EbpfVerifierViolationType,
  BPF_CLASS,
  BPF_OP,
  BPF_SRC,
  BPF_SIZE,
  EbpfJitAuditor,
  EbpfJitFindingType,
  EbpfSafetyEngine,
  audit,
} from '../src/index.mjs';
import { formatHoverMarkdown } from '../src/lsp/hover.mjs';
import { generateFixesForDiagnostic } from '../src/lsp/code_actions.mjs';

test('EbpfBytecodeVerifier - decodes 8-byte eBPF binary instruction buffer', () => {
  // r0 = 0 (mov r0, 0): opcode 0xb7, dst=0, src=0, off=0, imm=0
  const buf = Buffer.alloc(8);
  buf.writeUInt8(0xb7, 0); // BPF_ALU64 | BPF_MOV | BPF_K
  buf.writeUInt8(0x00, 1); // dst=0, src=0
  buf.writeInt16LE(0, 2);  // off=0
  buf.writeInt32LE(0, 4);  // imm=0

  const insn = decodeInstruction(buf, 0);
  assert.ok(insn);
  assert.equal(insn.opcode, 0xb7);
  assert.equal(insn.dst, 0);
  assert.equal(insn.src, 0);
  assert.equal(insn.imm, 0);

  const disasm = disassembleInstruction(insn, 0);
  assert.ok(disasm.includes('r0 = 0'));
});

test('EbpfBytecodeVerifier - verifies valid eBPF program with exit code 0', () => {
  const verifier = new EbpfBytecodeVerifier();

  // Program:
  // 0: r0 = 0
  // 1: exit
  const instructions = [
    { opcode: 0xb7, dst: 0, src: 0, off: 0, imm: 0 },
    { opcode: 0x95, dst: 0, src: 0, off: 0, imm: 0 },
  ];

  const report = verifier.verifyBytecode(instructions);
  assert.equal(report.valid, true);
  assert.equal(report.violationCount, 0);
  assert.ok(report.verifierLog.includes('processed 2 insns'));
});

test('EbpfBytecodeVerifier - rejects uninitialized register read', () => {
  const verifier = new EbpfBytecodeVerifier();

  // Program reads uninitialized r2 into r0:
  // 0: r0 = r2  (r2 is NOT_INIT)
  // 1: exit
  const instructions = [
    { opcode: 0xbf, dst: 0, src: 2, off: 0, imm: 0 }, // mov r0, r2
    { opcode: 0x95, dst: 0, src: 0, off: 0, imm: 0 },
  ];

  const report = verifier.verifyBytecode(instructions);
  assert.equal(report.valid, false);
  assert.ok(report.violations.some((v) => v.type === EbpfVerifierViolationType.UNINITIALIZED_REGISTER));
  assert.ok(report.verifierLog.includes('R2 !read_ok'));
});

test('EbpfBytecodeVerifier - rejects writing to read-only frame pointer r10', () => {
  const verifier = new EbpfBytecodeVerifier();

  // Program attempts to overwrite r10:
  // 0: r10 = 0
  const instructions = [
    { opcode: 0xb7, dst: 10, src: 0, off: 0, imm: 0 },
  ];

  const report = verifier.verifyBytecode(instructions);
  assert.equal(report.valid, false);
  assert.ok(report.violations.some((v) => v.type === EbpfVerifierViolationType.READ_ONLY_REGISTER_WRITE));
});

test('EbpfBytecodeVerifier - rejects stack memory access exceeding 512 bytes', () => {
  const verifier = new EbpfBytecodeVerifier();

  // Program accesses r10 - 520 (exceeds 512-byte stack frame limit):
  // 0: r0 = *(u64 *)(r10 - 520)
  const instructions = [
    { opcode: 0x79, dst: 0, src: 10, off: -520, imm: 0 },
    { opcode: 0x95, dst: 0, src: 0, off: 0, imm: 0 },
  ];

  const report = verifier.verifyBytecode(instructions);
  assert.equal(report.valid, false);
  assert.ok(report.violations.some((v) => v.type === EbpfVerifierViolationType.STACK_OUT_OF_BOUNDS));
  assert.ok(report.verifierLog.includes('invalid stack access'));
});

test('EbpfBytecodeVerifier - rejects unaligned stack access', () => {
  const verifier = new EbpfBytecodeVerifier();

  // Program performs 8-byte load from unaligned offset -10:
  // 0: r0 = *(u64 *)(r10 - 10)
  const instructions = [
    { opcode: 0x79, dst: 0, src: 10, off: -10, imm: 0 },
    { opcode: 0x95, dst: 0, src: 0, off: 0, imm: 0 },
  ];

  const report = verifier.verifyBytecode(instructions);
  assert.equal(report.valid, false);
  assert.ok(report.violations.some((v) => v.type === EbpfVerifierViolationType.UNALIGNED_STACK_ACCESS));
});

test('EbpfBytecodeVerifier - rejects pointer addition type confusion', () => {
  const verifier = new EbpfBytecodeVerifier();

  // Program: r0 = r10; r0 += r1 (math between two pointers)
  const instructions = [
    { opcode: 0xbf, dst: 0, src: 10, off: 0, imm: 0 }, // r0 = r10 (PTR_TO_STACK)
    { opcode: 0x0f, dst: 0, src: 1, off: 0, imm: 0 },  // r0 += r1 (PTR_TO_CTX)
    { opcode: 0x95, dst: 0, src: 0, off: 0, imm: 0 },
  ];

  const report = verifier.verifyBytecode(instructions);
  assert.equal(report.valid, false);
  assert.ok(report.violations.some((v) => v.type === EbpfVerifierViolationType.POINTER_TYPE_CONFUSION));
});

test('EbpfJitAuditor - flags restricted helper calls in unprivileged context', () => {
  const auditor = new EbpfJitAuditor();

  // Bytecode calling helper 4 (bpf_probe_read) in unprivileged context:
  const instructions = [
    { opcode: 0x85, dst: 0, src: 0, off: 0, imm: 4 }, // call 4
  ];

  const report = auditor.auditInstructions(instructions, { unprivileged: true });
  assert.equal(report.valid, false);
  assert.ok(report.violations.some((v) => v.type === EbpfJitFindingType.UNPRIVILEGED_RESTRICTED_HELPER));
});

test('EbpfJitAuditor - flags unblinded suspect constants (0x90909090 spray)', () => {
  const auditor = new EbpfJitAuditor();

  // Instruction setting r1 = 0x90909090 (NOP sled spray):
  const instructions = [
    { opcode: 0xb7, dst: 1, src: 0, off: 0, imm: 0x90909090 },
  ];

  const report = auditor.auditInstructions(instructions);
  assert.equal(report.valid, false);
  assert.ok(report.violations.some((v) => v.type === EbpfJitFindingType.UNBLINDED_JIT_CONSTANT_SPRAY));
});

test('EbpfSafetyEngine - coordinates audit and synthesizes remediation helpers', () => {
  const engine = new EbpfSafetyEngine();

  const boundsFix = engine.synthesizePacketBoundsCheck('data', 'data_end', 'struct ethhdr');
  assert.ok(boundsFix.includes('if ((void *)(data + sizeof(struct ethhdr)) > data_end)'));
  assert.ok(boundsFix.includes('return XDP_DROP;'));

  const blindingFix = engine.synthesizeConstantBlinding(0x90909090);
  assert.equal(blindingFix.originalImm, 0x90909090);
  assert.ok(blindingFix.cSnippet.includes('BPF_JIT_BLIND_CONSTANTS'));
});

test('Audit - CLI & API populates ebpf summary metrics', async () => {
  const vulnPath = path.resolve('fixtures/vulnerable/c_sec_026_ebpf_verifier.c');
  const result = await audit(vulnPath, { ebpf: true });

  assert.ok(result.summary.ebpf);
  assert.ok(result.summary.ebpf.verifierRejectedCount > 0);
  assert.ok(result.allFindings.some((f) => f.ruleId === 'C-SEC-026'));
});

test('LSP Hover - provides remediation guidance for C-SEC-026 and C-SEC-027', () => {
  const hover26 = formatHoverMarkdown({ ruleId: 'C-SEC-026' });
  assert.ok(hover26.includes('data_end'));
  assert.ok(hover26.includes('512 bytes'));

  const hover27 = formatHoverMarkdown({ ruleId: 'C-SEC-027' });
  assert.ok(hover27.includes('CAP_BPF'));
  assert.ok(hover27.includes('bpf_jit_harden'));
});

test('LSP CodeAction - synthesizes QuickFix for C-SEC-026 and C-SEC-027', () => {
  const uri = 'file:///test.c';
  const text = '    struct ethhdr *eth = (struct ethhdr *)data;\n';
  const lines = [text.trimEnd()];
  const diag = {
    code: 'C-SEC-026',
    range: { start: { line: 0, character: 4 }, end: { line: 0, character: 30 } },
  };

  const fixes = generateFixesForDiagnostic(uri, text, lines, diag);
  assert.ok(fixes.length > 0);
  assert.ok(fixes[0].title.includes('Insert eBPF bounds check'));
});

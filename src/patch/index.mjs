// Enterprise Binary Rewriting & Automated Hotpatch Synthesizer Module
// Zero external runtime dependencies - pure Node.js ESM

export {
  PatchSynthesizer,
  PatchTargetArch,
  PatchType,
  X86_OPCODES,
  ARM64_OPCODES,
  WASM_OPCODES,
} from './patch_synthesizer.mjs';

export {
  HotpatchManager,
  PatchStatus,
} from './hotpatch_manager.mjs';

export {
  PatchAuditor,
  PatchAuditFindingType,
} from './patch_auditor.mjs';

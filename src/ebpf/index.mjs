// Public Linux Kernel eBPF, JIT & LSM Hook Verifier Subsystem Exports
// Pure Node.js ESM - Zero third-party runtime dependencies

export {
  BPF_CLASS,
  BPF_OP,
  BPF_SRC,
  BPF_SIZE,
  EbpfRegisterType,
  EbpfVerifierViolationType,
  decodeInstruction,
  disassembleInstruction,
  EbpfBytecodeVerifier,
} from './ebpf_bytecode_verifier.mjs';

export {
  RESTRICTED_BPF_HELPERS,
  SUSPECT_JIT_CONSTANTS,
  EbpfJitFindingType,
  EbpfJitAuditor,
} from './ebpf_jit_auditor.mjs';

export {
  STANDARD_LSM_HOOKS,
  SLEEPABLE_BPF_HELPERS,
  EbpfLsmFindingType,
  EbpfLsmAuditor,
} from './ebpf_lsm_auditor.mjs';

export {
  KernelCredFindingType,
  SENSITIVE_CRED_FIELDS,
  KernelCredAuditor,
} from './kernel_cred_auditor.mjs';

export {
  EbpfSafetyEngine,
  runEbpfSafetyAudit,
} from './ebpf_engine.mjs';

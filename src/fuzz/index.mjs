// Public exports for Differential Security Fuzzing & Crash Oracle module
// Zero third-party runtime dependencies - pure Node.js ESM

export {
  CorpusSynthesizer,
  synthesizeCorpus,
  mutateInput,
  BOUNDARY_INTEGERS,
  FORMAT_STRING_PAYLOADS,
  DELIMITER_PAYLOADS,
  generateStringOfLength,
} from './corpus_synthesizer.mjs';

export {
  SanitizerOracle,
  parseSanitizerLog,
  correlateSanitizerWithFindings,
  predictSanitizerDefect,
  ASAN_DEFECT_MAP,
  UBSAN_DEFECT_MAP,
} from './sanitizer_oracle.mjs';

export {
  DifferentialFuzzer,
  runDifferentialFuzzing,
} from './differential_fuzzer.mjs';

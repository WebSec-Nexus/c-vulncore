// Enterprise Multi-Target Binary & Intermediate Representation (IR) Ingestion Engine
// Zero external runtime dependencies - pure Node.js ESM

export {
  LlvmIrParser,
  parseLlvmIr,
  auditLlvmIr,
  isBitcodeBuffer,
} from './llvm_ir_parser.mjs';

export {
  WasmParser,
  parseWasm,
  auditWasm,
  isWasmBinary,
} from './wasm_parser.mjs';

export {
  SymbolCrossVerifier,
  crossVerifyFindings,
  CrossVerifyStatus,
} from './symbol_cross_verifier.mjs';

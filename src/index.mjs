// Enterprise C/C++ (C11/C23, C++20) AST SAST, vcpkg/Conan/CMake SCA,
// and Multi-Target LLVM IR / WebAssembly Cross-Verification Engine
// Main Public API Entry Point
// Zero external runtime dependencies - pure Node.js ESM

import fs from 'node:fs';
import path from 'node:path';
import { RuleManager, ALL_RULES } from './rules/rule_manager.mjs';
import { ScaEngine } from './sca/index.mjs';
import { calculateCvss31, parseVectorString } from './cvss/cvss_calculator.mjs';
import {
  formatConsoleReport,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
} from './reporters/index.mjs';
import { parse, walk, CASTParser } from './core/c_ast_parser.mjs';
import { tokenize, CLexer } from './core/c_lexer.mjs';
import { CPreprocessor, preprocess } from './core/c_preprocessor.mjs';
import { MemoryTracker, PointerState } from './core/memory_tracker.mjs';
import { TaintEngine } from './core/taint_engine.mjs';
import {
  parseCompileCommands,
  extractCompilerFlags,
  auditCompileCommands,
} from './core/compile_commands.mjs';
import {
  LspServer,
  createLspServer,
  startLspStdio,
} from './lsp/index.mjs';
import {
  CallGraph,
  CallGraphNode,
  CallSite,
  buildCallGraphFromAST,
  buildProjectCallGraph,
  ExploitabilityEngine,
  predictExploitability,
  triageFindings,
} from './triage/index.mjs';
import {
  LlvmIrParser,
  parseLlvmIr,
  auditLlvmIr,
  isBitcodeBuffer,
  WasmParser,
  parseWasm,
  auditWasm,
  isWasmBinary,
  SymbolCrossVerifier,
  crossVerifyFindings,
  CrossVerifyStatus,
} from './ir/index.mjs';
import {
  SmtSolver,
  Term,
  Constraint,
  OrConstraint,
  PathConstraintTracker,
  PathContext,
  astToTerm,
  astToConstraints,
  InvariantChecker,
  VerificationStatus,
  PLATFORM_LIMITS,
} from './formal/index.mjs';
import {
  CorpusSynthesizer,
  synthesizeCorpus,
  mutateInput,
  BOUNDARY_INTEGERS,
  FORMAT_STRING_PAYLOADS,
  DELIMITER_PAYLOADS,
  generateStringOfLength,
  SanitizerOracle,
  parseSanitizerLog,
  correlateSanitizerWithFindings,
  predictSanitizerDefect,
  DifferentialFuzzer,
  runDifferentialFuzzing,
} from './fuzz/index.mjs';
import {
  MteAuditor,
  MteFindingType,
  CheriAuditor,
  CheriFindingType,
  HardwareSafetyEngine,
  HardwareArchType,
  runHardwareSafetyAudit,
} from './hardware/index.mjs';
import {
  PatchSynthesizer,
  PatchTargetArch,
  PatchType,
  HotpatchManager,
  PatchStatus,
  PatchAuditor,
  PatchAuditFindingType,
} from './patch/index.mjs';
import {
  SpectreV1Auditor,
  SPECULATION_BARRIERS,
  CacheTimingAuditor,
  SpeculationEngine,
  SpeculationFindingType,
  runSpeculationAudit,
} from './speculation/index.mjs';
import {
  BPF_CLASS,
  BPF_OP,
  BPF_SRC,
  BPF_SIZE,
  EbpfRegisterType,
  EbpfVerifierViolationType,
  decodeInstruction,
  disassembleInstruction,
  EbpfBytecodeVerifier,
  RESTRICTED_BPF_HELPERS,
  SUSPECT_JIT_CONSTANTS,
  EbpfJitFindingType,
  EbpfJitAuditor,
  STANDARD_LSM_HOOKS,
  SLEEPABLE_BPF_HELPERS,
  EbpfLsmFindingType,
  EbpfLsmAuditor,
  KernelCredFindingType,
  SENSITIVE_CRED_FIELDS,
  KernelCredAuditor,
  EbpfSafetyEngine,
  runEbpfSafetyAudit,
} from './ebpf/index.mjs';
import {
  SECRET_KEYWORDS,
  CRYPTO_FUNCTION_PATTERN,
  VERIFICATION_FUNCTION_PATTERN,
  VARIABLE_TIME_COMPARE_FUNCS,
  SAFE_CONSTANT_TIME_COMPARE_FUNCS,
  ConstantTimeFindingType,
  ConstantTimeAuditor,
  CRITICAL_SECURITY_GATE_PATTERN,
  CRITICAL_ACTIONS,
  SECURITY_FLAG_PATTERN,
  CRYPTO_ROUND_FUNCTION_PATTERN,
  RSA_CRT_FUNCTION_PATTERN,
  FaultInjectionFindingType,
  GlitchFaultModel,
  FaultInjectionAuditor,
  CryptoSafetyEngine,
  runCryptoSafetyAudit,
} from './crypto/index.mjs';
import {
  PageStateFindingType,
  EnclaveArchType,
  PageStateAuditor,
  AttestationFindingType,
  AttestationAuditor,
  MemoryCloakingFindingType,
  MemoryCloakingAuditor,
  GpaAliasingFindingType,
  GpaAliasingAuditor,
  ConfidentialSafetyEngine,
  runConfidentialSafetyAudit,
} from './confidential/index.mjs';
import {
  PqcMigrationFindingType,
  PqcSchemeType,
  PqcMigrationAuditor,
  LatticeNttFindingType,
  LatticeNttAuditor,
  PqcSafetyEngine,
  runPqcSafetyAudit,
} from './pqc/index.mjs';
import {
  EnclaveAepFindingType,
  EnclaveModelType,
  AepControlledChannelAuditor,
  TrustzoneFindingType,
  TrustzoneTransitionAuditor,
  EnclaveSafetyEngine,
  runEnclaveSafetyAudit,
} from './enclave/index.mjs';
import {
  QkdFindingType,
  QkdProtocolType,
  QkdProtocolAuditor,
  PhotonicFindingType,
  PhotonicEntropyAuditor,
  QkdReconciliationFindingType,
  QkdReconciliationAuditor,
  PrivacyAmplificationFindingType,
  PrivacyAmplificationAuditor,
  CvQkdFindingType,
  CvQkdProtocolType,
  CV_QKD_CONSTANTS,
  CvQkdAuditor,
  QkdSafetyEngine,
  runQkdSafetyAudit,
} from './qkd/index.mjs';
import {
  TensorDimFindingType,
  AiFrameworkType,
  TensorDimensionAuditor,
  AiSandboxFindingType,
  ModelSandboxAuditor,
  NeuralKernelFindingType,
  NeuralKernelAuditor,
  TensorNonInterferenceFindingType,
  TensorSandboxAuditor,
  NeuralSafetyEngine,
  runNeuralSafetyAudit,
} from './neural/index.mjs';
import {
  MicrocodeFaultType,
  MicrocodeArchType,
  MicrocodeFuzzer,
  BootromGlitchFindingType,
  BootromGlitchAuditor,
  MicrocodeSafetyEngine,
  runMicrocodeSafetyAudit,
} from './microcode/index.mjs';
import {
  GpuBoundsFindingType,
  GpuBoundsAuditor,
  SubgroupLeakFindingType,
  SubgroupLeakAuditor,
  GpuSafetyEngine,
  GpuFrameworkType,
} from './gpu/index.mjs';
import {
  ZkConstraintFindingType,
  ZkConstraintAuditor,
  WitnessSoundnessFindingType,
  WitnessSoundnessAuditor,
  ZkSafetyEngine,
  ZkFrameworkType,
} from './zk/index.mjs';
import {
  BusProtocolType,
  BusCryptoFindingType,
  BusCryptoAuditor,
  TpmCommandPhase,
  TpmStateFindingType,
  TpmStateAuditor,
  RotSafetyEngine,
  runRotSafetyAudit,
} from './rot/index.mjs';
import {
  ShsSchemeType,
  OtsReuseFindingType,
  StatePersistenceFindingType,
  RFC8554_LMS_PARAMETERS,
  RFC8391_XMSS_PARAMETERS,
  OtsKeyReuseAuditor,
  StatePersistenceAuditor,
  ShsSafetyEngine,
  runShsSafetyAudit,
} from './shs/index.mjs';

export {
  CxlProtocolType,
  CxlBiasMode,
  CxlCacheState,
  CxlCacheFindingType,
  PcieIdeFindingType,
  CXL_HARDWARE_CONSTANTS,
  CxlCoherentCacheAuditor,
  PcieIdeCryptoAuditor,
  CxlSafetyEngine,
  runCxlSafetyAudit,
} from './cxl/index.mjs';

export {
  UcieProtocolType,
  UcieFlitFormat,
  UcieDieRole,
  UcieLinkFindingType,
  DieAttestationFindingType,
  UCIE_HARDWARE_CONSTANTS,
  UcieLinkEncryptionAuditor,
  DieAttestationAuditor,
  UcieSafetyEngine,
  runUcieSafetyAudit,
} from './ucie/index.mjs';

export {
  NeuromorphicModelType,
  SpikeFindingType,
  MemristorFindingType,
  NEUROMORPHIC_CONSTANTS,
  SpikePotentialAuditor,
  MemristorDriftAuditor,
  NeuromorphicSafetyEngine,
  runNeuromorphicSafetyAudit,
} from './neuromorphic/index.mjs';

export {
  RuleManager,
  ALL_RULES,
  ScaEngine,
  calculateCvss31,
  parseVectorString,
  formatConsoleReport,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  parse,
  walk,
  CASTParser,
  tokenize,
  CLexer,
  CPreprocessor,
  preprocess,
  MemoryTracker,
  PointerState,
  TaintEngine,
  parseCompileCommands,
  extractCompilerFlags,
  auditCompileCommands,
  LspServer,
  createLspServer,
  startLspStdio,
  CallGraph,
  CallGraphNode,
  CallSite,
  buildCallGraphFromAST,
  buildProjectCallGraph,
  ExploitabilityEngine,
  predictExploitability,
  triageFindings,
  LlvmIrParser,
  parseLlvmIr,
  auditLlvmIr,
  isBitcodeBuffer,
  WasmParser,
  parseWasm,
  auditWasm,
  isWasmBinary,
  SymbolCrossVerifier,
  crossVerifyFindings,
  CrossVerifyStatus,
  SmtSolver,
  Term,
  Constraint,
  OrConstraint,
  PathConstraintTracker,
  PathContext,
  astToTerm,
  astToConstraints,
  InvariantChecker,
  VerificationStatus,
  PLATFORM_LIMITS,
  CorpusSynthesizer,
  synthesizeCorpus,
  mutateInput,
  BOUNDARY_INTEGERS,
  FORMAT_STRING_PAYLOADS,
  DELIMITER_PAYLOADS,
  generateStringOfLength,
  SanitizerOracle,
  parseSanitizerLog,
  correlateSanitizerWithFindings,
  predictSanitizerDefect,
  DifferentialFuzzer,
  runDifferentialFuzzing,
  MteAuditor,
  MteFindingType,
  CheriAuditor,
  CheriFindingType,
  HardwareSafetyEngine,
  HardwareArchType,
  runHardwareSafetyAudit,
  PatchSynthesizer,
  PatchTargetArch,
  PatchType,
  HotpatchManager,
  PatchStatus,
  PatchAuditor,
  PatchAuditFindingType,
  SpectreV1Auditor,
  SPECULATION_BARRIERS,
  CacheTimingAuditor,
  SpeculationEngine,
  SpeculationFindingType,
  runSpeculationAudit,
  BPF_CLASS,
  BPF_OP,
  BPF_SRC,
  BPF_SIZE,
  EbpfRegisterType,
  EbpfVerifierViolationType,
  decodeInstruction,
  disassembleInstruction,
  EbpfBytecodeVerifier,
  RESTRICTED_BPF_HELPERS,
  SUSPECT_JIT_CONSTANTS,
  EbpfJitFindingType,
  EbpfJitAuditor,
  STANDARD_LSM_HOOKS,
  SLEEPABLE_BPF_HELPERS,
  EbpfLsmFindingType,
  EbpfLsmAuditor,
  KernelCredFindingType,
  SENSITIVE_CRED_FIELDS,
  KernelCredAuditor,
  EbpfSafetyEngine,
  runEbpfSafetyAudit,
  SECRET_KEYWORDS,
  CRYPTO_FUNCTION_PATTERN,
  VERIFICATION_FUNCTION_PATTERN,
  VARIABLE_TIME_COMPARE_FUNCS,
  SAFE_CONSTANT_TIME_COMPARE_FUNCS,
  ConstantTimeFindingType,
  ConstantTimeAuditor,
  CRITICAL_SECURITY_GATE_PATTERN,
  CRITICAL_ACTIONS,
  SECURITY_FLAG_PATTERN,
  CRYPTO_ROUND_FUNCTION_PATTERN,
  RSA_CRT_FUNCTION_PATTERN,
  FaultInjectionFindingType,
  GlitchFaultModel,
  FaultInjectionAuditor,
  CryptoSafetyEngine,
  runCryptoSafetyAudit,
  PageStateFindingType,
  EnclaveArchType,
  PageStateAuditor,
  AttestationFindingType,
  AttestationAuditor,
  MemoryCloakingFindingType,
  MemoryCloakingAuditor,
  GpaAliasingFindingType,
  GpaAliasingAuditor,
  ConfidentialSafetyEngine,
  runConfidentialSafetyAudit,
  PqcMigrationFindingType,
  PqcSchemeType,
  PqcMigrationAuditor,
  LatticeNttFindingType,
  LatticeNttAuditor,
  PqcSafetyEngine,
  runPqcSafetyAudit,
  EnclaveAepFindingType,
  EnclaveModelType,
  AepControlledChannelAuditor,
  TrustzoneFindingType,
  TrustzoneTransitionAuditor,
  EnclaveSafetyEngine,
  runEnclaveSafetyAudit,
  QkdFindingType,
  QkdProtocolType,
  QkdProtocolAuditor,
  PhotonicFindingType,
  PhotonicEntropyAuditor,
  QkdReconciliationFindingType,
  QkdReconciliationAuditor,
  PrivacyAmplificationFindingType,
  PrivacyAmplificationAuditor,
  CvQkdFindingType,
  CV_QKD_CONSTANTS,
  CvQkdAuditor,
  QkdSafetyEngine,
  runQkdSafetyAudit,
  TensorDimFindingType,
  AiFrameworkType,
  TensorDimensionAuditor,
  AiSandboxFindingType,
  ModelSandboxAuditor,
  NeuralKernelFindingType,
  NeuralKernelAuditor,
  TensorNonInterferenceFindingType,
  TensorSandboxAuditor,
  NeuralSafetyEngine,
  runNeuralSafetyAudit,
  MicrocodeFaultType,
  MicrocodeArchType,
  MicrocodeFuzzer,
  BootromGlitchFindingType,
  BootromGlitchAuditor,
  MicrocodeSafetyEngine,
  runMicrocodeSafetyAudit,
  GpuBoundsFindingType,
  GpuBoundsAuditor,
  SubgroupLeakFindingType,
  SubgroupLeakAuditor,
  GpuSafetyEngine,
  GpuFrameworkType,
  ZkConstraintFindingType,
  ZkConstraintAuditor,
  WitnessSoundnessFindingType,
  WitnessSoundnessAuditor,
  ZkSafetyEngine,
  ZkFrameworkType,
  BusProtocolType,
  BusCryptoFindingType,
  BusCryptoAuditor,
  TpmCommandPhase,
  TpmStateFindingType,
  TpmStateAuditor,
  RotSafetyEngine,
  runRotSafetyAudit,
  ShsSchemeType,
  OtsReuseFindingType,
  StatePersistenceFindingType,
  RFC8554_LMS_PARAMETERS,
  RFC8391_XMSS_PARAMETERS,
  OtsKeyReuseAuditor,
  StatePersistenceAuditor,
  ShsSafetyEngine,
  runShsSafetyAudit,
};

export function auditSourceCode(source, filePath = 'anonymous.c', options = {}) {
  const ruleManager = new RuleManager(options);
  const findings = ruleManager.auditSource(source, filePath);
  const formalProofs = ruleManager.getFormalProofs();
  let processedFindings = findings;
  if (options.triage) {
    processedFindings = triageFindings(findings, ruleManager.getCallGraph(), options);
  }
  const result = { findings: processedFindings, callGraph: ruleManager.getCallGraph() };
  if (options.formal || formalProofs.length > 0) {
    result.formalProofs = formalProofs;
  }
  return result;
}

export function auditDependencies(dirPath = process.cwd(), options = {}) {
  const scaEngine = new ScaEngine(options);
  return scaEngine.scanDirectory(dirPath);
}

export async function audit(targetPath = process.cwd(), options = {}) {
  const ruleManager = new RuleManager(options);
  const scaEngine = new ScaEngine(options);

  const runSast = !options.scaOnly;
  const runSca = !options.sastOnly;

  let sastFindings = [];
  let scaFindings = [];
  let irModule = null;
  let wasmModule = null;

  // Explicit IR / Wasm options
  if (options.irFile) {
    const irPath = path.resolve(process.cwd(), options.irFile);
    if (fs.existsSync(irPath)) {
      const irBuf = fs.readFileSync(irPath);
      irModule = parseLlvmIr(irBuf, irPath);
    }
  }

  if (options.wasmFile) {
    const wasmPath = path.resolve(process.cwd(), options.wasmFile);
    if (fs.existsSync(wasmPath)) {
      const wasmBuf = fs.readFileSync(wasmPath);
      wasmModule = parseWasm(wasmBuf, wasmPath);
    }
  }

  if (options.compileCommands) {
    const ccRes = ruleManager.auditCompilationDatabase(options.compileCommands, options);
    sastFindings = ccRes.findings;
  } else {
    const stat = fs.statSync(targetPath);

    if (stat.isDirectory()) {
      if (runSast) {
        sastFindings = ruleManager.auditDirectory(targetPath);

        // Auto-discover IR or Wasm files in the directory if crossVerify is requested or by default
        const irFiles = [];
        const wasmFiles = [];
        const scanDirForBinaries = (dir) => {
          for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
            if (ent.isDirectory()) {
              if (ent.name !== 'node_modules' && ent.name !== '.git' && ent.name !== 'build') {
                scanDirForBinaries(path.join(dir, ent.name));
              }
            } else if (ent.isFile()) {
              const ext = path.extname(ent.name).toLowerCase();
              if (ext === '.ll' || ext === '.bc') {
                irFiles.push(path.join(dir, ent.name));
              } else if (ext === '.wasm' || ext === '.wat') {
                wasmFiles.push(path.join(dir, ent.name));
              }
            }
          }
        };
        scanDirForBinaries(targetPath);

        if (!irModule && irFiles.length > 0) {
          try {
            const buf = fs.readFileSync(irFiles[0]);
            irModule = parseLlvmIr(buf, irFiles[0]);
          } catch {}
        }
        if (!wasmModule && wasmFiles.length > 0) {
          try {
            const buf = fs.readFileSync(wasmFiles[0]);
            wasmModule = parseWasm(buf, wasmFiles[0]);
          } catch {}
        }
      }
      if (runSca) scaFindings = scaEngine.scanDirectory(targetPath);
    } else if (stat.isFile()) {
      const ext = path.extname(targetPath).toLowerCase();
      const base = path.basename(targetPath).toLowerCase();

      if (base === 'compile_commands.json') {
        const ccRes = ruleManager.auditCompilationDatabase(targetPath, options);
        sastFindings = ccRes.findings;
      } else if (['.c', '.h', '.cpp', '.hpp', '.cc', '.cxx'].includes(ext)) {
        if (runSast) sastFindings = ruleManager.auditFile(targetPath);
      } else if (ext === '.ll' || ext === '.bc') {
        const buf = fs.readFileSync(targetPath);
        irModule = parseLlvmIr(buf, targetPath);
      } else if (ext === '.wasm' || ext === '.wat') {
        const buf = fs.readFileSync(targetPath);
        wasmModule = parseWasm(buf, targetPath);
      } else if (
        base === 'vcpkg.json' ||
        base === 'conanfile.txt' ||
        base === 'conan.lock' ||
        base === 'cmakelists.txt' ||
        ext === '.cmake'
      ) {
        if (runSca) scaFindings = scaEngine.scanManifestFile(targetPath);
      } else {
        if (runSast) sastFindings = ruleManager.auditFile(targetPath);
      }
    }
  }

  // Cross-verification when IR or Wasm module is present or crossVerify is requested
  let crossVerificationSummary = null;
  if (irModule || wasmModule || options.crossVerify) {
    const cvRes = crossVerifyFindings(sastFindings, irModule, wasmModule, options);
    sastFindings = cvRes.findings;
    crossVerificationSummary = cvRes.summary;
  }

  // AddressSanitizer / UBSan log correlation
  if (options.asanLog) {
    const asanPath = path.resolve(process.cwd(), options.asanLog);
    if (fs.existsSync(asanPath)) {
      const logContent = fs.readFileSync(asanPath, 'utf8');
      const reports = parseSanitizerLog(logContent);
      sastFindings = correlateSanitizerWithFindings(reports, sastFindings);
    }
  }

  let allFindings = [...sastFindings, ...scaFindings];
  const callGraph = ruleManager.getCallGraph();

  if (options.triage) {
    allFindings = triageFindings(allFindings, callGraph, options);
  } else {
    allFindings.sort((a, b) => {
      const scoreA = a.cvss?.score || 0;
      const scoreB = b.cvss?.score || 0;
      return scoreB - scoreA;
    });
  }

  const summary = {
    total: allFindings.length,
    sastCount: sastFindings.length,
    scaCount: scaFindings.length,
    critical: allFindings.filter((f) => (f.cvss?.severity || f.severity) === 'CRITICAL').length,
    high: allFindings.filter((f) => (f.cvss?.severity || f.severity) === 'HIGH').length,
    medium: allFindings.filter((f) => (f.cvss?.severity || f.severity) === 'MEDIUM').length,
    low: allFindings.filter((f) => (f.cvss?.severity || f.severity) === 'LOW').length,
  };

  if (crossVerificationSummary) {
    summary.crossVerification = crossVerificationSummary;
  }

  if (options.triage) {
    const exploitEngine = new ExploitabilityEngine(options);
    summary.triage = exploitEngine.generateSummary(allFindings);
  }

  const formalProofs = ruleManager.getFormalProofs();
  if (options.formal || formalProofs.length > 0) {
    summary.formalVerification = {
      totalChecks: formalProofs.length,
      provenSafe: formalProofs.filter((p) => p.status === VerificationStatus.PROVEN_SAFE).length,
      provenVulnerable: formalProofs.filter((p) => p.status === VerificationStatus.PROVEN_VULNERABLE).length,
      unbounded: formalProofs.filter(
        (p) => p.status === VerificationStatus.POTENTIALLY_UNBOUNDED || p.status === VerificationStatus.UNKNOWN
      ).length,
    };
  }

  const fuzzResults = ruleManager.getFuzzResults();
  if (options.fuzz || fuzzResults.length > 0) {
    let totalCorpus = 0;
    let functionsFuzzed = 0;
    let divergentCrashes = 0;
    const allPocs = [];
    for (const fr of fuzzResults) {
      if (fr.summary) {
        totalCorpus += fr.summary.totalCorpus || 0;
        functionsFuzzed += fr.summary.functionsFuzzed || 0;
        divergentCrashes += fr.summary.divergentCrashes || 0;
        if (Array.isArray(fr.summary.pocs)) allPocs.push(...fr.summary.pocs);
      }
    }
    summary.fuzzing = {
      functionsFuzzed,
      totalCorpus,
      divergentCrashes,
      sanitizerConfirmed: allFindings.filter((f) => f.sanitizerVerdict).length,
    };
  }

  const hardwareResults = ruleManager.getHardwareResults();
  const mteFindingsCount = allFindings.filter((f) => f.ruleId === 'C-SEC-021').length;
  const cheriFindingsCount = allFindings.filter((f) => f.ruleId === 'C-SEC-022').length;
  if (
    options.hardware ||
    options.mte ||
    options.cheri ||
    hardwareResults.length > 0 ||
    mteFindingsCount > 0 ||
    cheriFindingsCount > 0
  ) {
    summary.hardwareSafety = {
      mteViolations: mteFindingsCount,
      cheriViolations: cheriFindingsCount,
      totalHardwareViolations: mteFindingsCount + cheriFindingsCount,
    };
  }

  // Automated Hotpatch Synthesis (M10)
  const patchManager = new HotpatchManager(options);
  const patchSynthesizer = new PatchSynthesizer({
    arch: options.patchArch || PatchTargetArch.X86_64,
  });
  const patchResults = ruleManager.getPatchResults();
  const synthesizedPatches = [];

  if (options.patch || options.patchOut) {
    for (const finding of sastFindings) {
      if (
        ['C-SEC-001', 'C-SEC-002', 'C-SEC-003', 'C-SEC-004', 'C-SEC-010', 'C-SEC-019', 'C-SEC-020'].includes(
          finding.ruleId
        ) ||
        finding.severity === 'CRITICAL' ||
        finding.cvss?.severity === 'CRITICAL'
      ) {
        const patchRecord = patchSynthesizer.synthesizePatchForFinding(finding, options);
        patchManager.registerPatch(patchRecord.patch);
        synthesizedPatches.push(patchRecord);
      }
    }

    if (options.patchOut && synthesizedPatches.length > 0) {
      const outDir = path.resolve(process.cwd(), options.patchOut);
      if (!fs.existsSync(outDir)) {
        fs.mkdirSync(outDir, { recursive: true });
      }
      const manifest = patchManager.generateManifest();
      fs.writeFileSync(path.join(outDir, 'hotpatch_manifest.json'), JSON.stringify(manifest, null, 2), 'utf8');
      fs.writeFileSync(path.join(outDir, 'binary_hotpatch.hexdiff'), patchManager.generateHexDiff(), 'utf8');
      for (const p of synthesizedPatches) {
        const stub = patchManager.generateCStub(p.patch.id);
        fs.writeFileSync(path.join(outDir, `hotpatch_${p.patch.id}.c`), stub, 'utf8');
      }
    }
  }

  const patchViolationsCount = allFindings.filter((f) => f.ruleId === 'C-SEC-023').length;
  if (options.patch || synthesizedPatches.length > 0 || patchViolationsCount > 0 || patchResults.length > 0) {
    summary.hotpatch = {
      synthesizedPatches: synthesizedPatches.length,
      trampolinesGenerated: synthesizedPatches.filter((p) => p.patch?.hasFallback).length,
      patchViolations: patchViolationsCount,
      targetArch: options.patchArch || PatchTargetArch.X86_64,
    };
  }

  // Microarchitectural Speculation & Side-Channel (M11)
  const speculationResults = ruleManager.getSpeculationResults();
  const v1Count = allFindings.filter((f) => f.ruleId === 'C-SEC-024').length;
  const timingCount = allFindings.filter((f) => f.ruleId === 'C-SEC-025' && f.speculationType !== 'SPECULATIVE_STORE_BYPASS').length;
  const ssbCount = allFindings.filter((f) => f.ruleId === 'C-SEC-025' && f.speculationType === 'SPECULATIVE_STORE_BYPASS').length;
  let barriersCount = 0;
  for (const sr of speculationResults) {
    if (sr.barriersFound) barriersCount += sr.barriersFound;
  }

  if (
    options.speculation ||
    options.spectreV1 ||
    options.cacheTiming ||
    v1Count > 0 ||
    timingCount > 0 ||
    ssbCount > 0 ||
    speculationResults.length > 0
  ) {
    summary.speculation = {
      spectreV1Gadgets: v1Count,
      cacheTimingLeaks: timingCount,
      storeBypassLeaks: ssbCount,
      barriersFound: barriersCount,
      totalViolations: v1Count + timingCount + ssbCount,
    };
  }

  // Linux Kernel eBPF, JIT & LSM Hook Verifier (M12 & M22)
  const ebpfResults = ruleManager.getEbpfResults();
  const lsmResults = ruleManager.getLsmResults ? ruleManager.getLsmResults() : [];
  const verifierCount = allFindings.filter((f) => f.ruleId === 'C-SEC-026').length;
  const jitPrivilegeCount = allFindings.filter((f) => f.ruleId === 'C-SEC-027' && f.title?.includes('Privilege')).length;
  const jitSprayCount = allFindings.filter((f) => f.ruleId === 'C-SEC-027' && f.title?.includes('Spray')).length;
  const speculativeEbpfCount = allFindings.filter((f) => f.ruleId === 'C-SEC-027' && f.title?.includes('Speculative')).length;
  const lsmBypassCount = allFindings.filter((f) => f.ruleId === 'C-SEC-046').length;
  const credRaceCount = allFindings.filter((f) => f.ruleId === 'C-SEC-047').length;

  let totalProgramsAudited = 0;
  let lsmHooksAudited = 0;
  for (const eb of ebpfResults) {
    if (eb.programsAudited) totalProgramsAudited += eb.programsAudited;
    if (eb.auditedPrograms) totalProgramsAudited += eb.auditedPrograms;
    if (eb.lsmHooksAudited) lsmHooksAudited += eb.lsmHooksAudited;
  }
  for (const l of lsmResults) {
    if (l.lsmHooksAudited) lsmHooksAudited += l.lsmHooksAudited;
  }

  if (
    options.ebpf ||
    options.ebpfVerifier ||
    options.ebpfJit ||
    options.ebpfLsm ||
    options.kernelCred ||
    verifierCount > 0 ||
    jitPrivilegeCount > 0 ||
    jitSprayCount > 0 ||
    speculativeEbpfCount > 0 ||
    lsmBypassCount > 0 ||
    credRaceCount > 0 ||
    ebpfResults.length > 0 ||
    lsmResults.length > 0
  ) {
    summary.ebpf = {
      totalProgramsAudited: Math.max(totalProgramsAudited, verifierCount > 0 || jitPrivilegeCount > 0 || lsmBypassCount > 0 ? 1 : 0),
      verifierPassedCount: Math.max(0, totalProgramsAudited - verifierCount),
      verifierRejectedCount: verifierCount,
      jitPrivilegeViolations: jitPrivilegeCount,
      unblindedConstantsCount: jitSprayCount,
      speculativeJitHazards: speculativeEbpfCount,
      lsmHooksAudited: Math.max(lsmHooksAudited, lsmBypassCount > 0 ? 1 : 0),
      lsmSecurityBypasses: lsmBypassCount,
      credMutationHazards: credRaceCount,
      totalViolations: verifierCount + jitPrivilegeCount + jitSprayCount + speculativeEbpfCount + lsmBypassCount + credRaceCount,
    };
  }

  // Cryptographic Constant-Time & Fault Injection (M13)
  const cryptoResults = ruleManager.getCryptoResults();
  const ctCount = allFindings.filter((f) => f.ruleId === 'C-SEC-028').length;
  const fiCount = allFindings.filter((f) => f.ruleId === 'C-SEC-029').length;
  let simulatedFaults = 0;
  let bypassedChecks = 0;
  let resilienceScore = 100.0;

  for (const cr of cryptoResults) {
    if (cr.dfaSimulation) {
      simulatedFaults += cr.dfaSimulation.simulatedFaults || 0;
      bypassedChecks += cr.dfaSimulation.bypassedChecks || 0;
      if (cr.dfaSimulation.glitchResilienceScore !== undefined) {
        resilienceScore = cr.dfaSimulation.glitchResilienceScore;
      }
    }
  }

  if (
    options.crypto ||
    options.constantTime ||
    options.faultInjection ||
    options.glitchSimulate ||
    ctCount > 0 ||
    fiCount > 0 ||
    cryptoResults.length > 0
  ) {
    summary.crypto = {
      constantTimeLeaks: ctCount,
      faultInjectionViolations: fiCount,
      totalCryptoViolations: ctCount + fiCount,
      dfaSimulation: {
        simulatedFaults,
        bypassedChecks,
        glitchResilienceScore:
          simulatedFaults > 0
            ? Math.round((1 - bypassedChecks / simulatedFaults) * 1000) / 10
            : resilienceScore,
      },
    };
  }

  // Hypervisor-Level Confidential Computing & Memory Isolation (M14 & M24)
  const confidentialResults = ruleManager.getConfidentialResults();
  const pageStateCount = allFindings.filter((f) => f.ruleId === 'C-SEC-030').length;
  const attestationCount = allFindings.filter((f) => f.ruleId === 'C-SEC-031').length;
  const memoryCloakingCount = allFindings.filter((f) => f.ruleId === 'C-SEC-050').length;
  const gpaAliasingCount = allFindings.filter((f) => f.ruleId === 'C-SEC-051').length;
  let sevSnpViolations = 0;
  let tdxViolations = 0;
  let ccaViolations = 0;
  let boundaryViolations = 0;
  let staticNonceViolations = 0;
  let uncheckedStatusViolations = 0;
  let unverifiedMeasurementViolations = 0;
  let missingCertViolations = 0;
  let pfInvariantViolations = 0;
  let unvalidatedTransitionViolations = 0;
  let cloakingRemapViolations = 0;
  let registerLeakViolations = 0;
  let multiMappingViolations = 0;
  let pageSizeDesyncViolations = 0;
  let sharedBitMaskViolations = 0;
  let doubleAcceptViolations = 0;

  for (const cf of confidentialResults) {
    if (cf.sevSnpViolations) sevSnpViolations += cf.sevSnpViolations;
    if (cf.tdxViolations) tdxViolations += cf.tdxViolations;
    if (cf.ccaViolations) ccaViolations += cf.ccaViolations;
    if (cf.boundaryViolations) boundaryViolations += cf.boundaryViolations;
    if (cf.staticNonceViolations) staticNonceViolations += cf.staticNonceViolations;
    if (cf.uncheckedStatusViolations) uncheckedStatusViolations += cf.uncheckedStatusViolations;
    if (cf.unverifiedMeasurementViolations) unverifiedMeasurementViolations += cf.unverifiedMeasurementViolations;
    if (cf.missingCertViolations) missingCertViolations += cf.missingCertViolations;
    if (cf.pfInvariantViolations) pfInvariantViolations += cf.pfInvariantViolations;
    if (cf.unvalidatedTransitionViolations) unvalidatedTransitionViolations += cf.unvalidatedTransitionViolations;
    if (cf.cloakingRemapViolations) cloakingRemapViolations += cf.cloakingRemapViolations;
    if (cf.registerLeakViolations) registerLeakViolations += cf.registerLeakViolations;
    if (cf.multiMappingViolations) multiMappingViolations += cf.multiMappingViolations;
    if (cf.pageSizeDesyncViolations) pageSizeDesyncViolations += cf.pageSizeDesyncViolations;
    if (cf.sharedBitMaskViolations) sharedBitMaskViolations += cf.sharedBitMaskViolations;
    if (cf.doubleAcceptViolations) doubleAcceptViolations += cf.doubleAcceptViolations;
  }

  if (
    options.confidential ||
    options.pageState ||
    options.attestation ||
    options.cloaking ||
    options.memoryCloaking ||
    options.gpaAliasing ||
    options.enclavePf ||
    pageStateCount > 0 ||
    attestationCount > 0 ||
    memoryCloakingCount > 0 ||
    gpaAliasingCount > 0 ||
    confidentialResults.length > 0
  ) {
    summary.confidential = {
      totalConfidentialViolations: pageStateCount + attestationCount + memoryCloakingCount + gpaAliasingCount,
      pageStateViolations: pageStateCount,
      attestationViolations: attestationCount,
      memoryCloakingViolations: memoryCloakingCount,
      gpaAliasingViolations: gpaAliasingCount,
      sevSnpViolations,
      tdxViolations,
      ccaViolations,
      boundaryViolations,
      staticNonceViolations,
      uncheckedStatusViolations,
      unverifiedMeasurementViolations,
      missingCertViolations,
      pfInvariantViolations,
      unvalidatedTransitionViolations,
      cloakingRemapViolations,
      registerLeakViolations,
      multiMappingViolations,
      pageSizeDesyncViolations,
      sharedBitMaskViolations,
      doubleAcceptViolations,
      enclaveArch: options.enclaveType || 'ALL',
    };
  }

  // Post-Quantum Cryptography & Lattice Parameter Auditor (M15)
  const pqcResults = ruleManager.getPqcResults();
  const pqcMigrationCount = allFindings.filter((f) => f.ruleId === 'C-SEC-032').length;
  const latticeNttCount = allFindings.filter((f) => f.ruleId === 'C-SEC-033').length;
  let classicalDeprecations = 0;
  let mlkemViolations = 0;
  let mldsaViolations = 0;
  let slhdsaViolations = 0;
  let modularReductionViolations = 0;
  let centeredReductionViolations = 0;
  let barrettViolations = 0;
  let unblindedPolyViolations = 0;

  for (const pr of pqcResults) {
    if (pr.classicalDeprecations) classicalDeprecations += pr.classicalDeprecations;
    if (pr.mlkemViolations) mlkemViolations += pr.mlkemViolations;
    if (pr.mldsaViolations) mldsaViolations += pr.mldsaViolations;
    if (pr.slhdsaViolations) slhdsaViolations += pr.slhdsaViolations;
    if (pr.modularReductionViolations) modularReductionViolations += pr.modularReductionViolations;
    if (pr.centeredReductionViolations) centeredReductionViolations += pr.centeredReductionViolations;
    if (pr.barrettViolations) barrettViolations += pr.barrettViolations;
    if (pr.unblindedPolyViolations) unblindedPolyViolations += pr.unblindedPolyViolations;
  }

  if (
    options.pqc ||
    options.pqcMigration ||
    options.latticeNtt ||
    pqcMigrationCount > 0 ||
    latticeNttCount > 0 ||
    pqcResults.length > 0
  ) {
    summary.pqc = {
      totalPqcViolations: pqcMigrationCount + latticeNttCount,
      pqcMigrationViolations: pqcMigrationCount,
      latticeNttViolations: latticeNttCount,
      classicalDeprecations,
      mlkemViolations,
      mldsaViolations,
      slhdsaViolations,
      modularReductionViolations,
      centeredReductionViolations,
      barrettViolations,
      unblindedPolyViolations,
      pqcScheme: options.pqcScheme || 'ALL',
    };
  }

  // Enclave Transient Execution & Controlled-Channel Side-Channel Auditor (M16)
  const enclaveResults = ruleManager.getEnclaveResults();
  const aepLeakageCount = allFindings.filter((f) => f.ruleId === 'C-SEC-034').length;
  const trustzoneTransitionCount = allFindings.filter((f) => f.ruleId === 'C-SEC-035').length;
  let secretBranchViolations = 0;
  let secretTableViolations = 0;
  let unmaskedAepViolations = 0;
  let unalignedPageCrossingViolations = 0;
  let unscrubbedRegisterViolations = 0;
  let unvalidatedSmcPointerViolations = 0;
  let worldStateDesyncViolations = 0;

  for (const er of enclaveResults) {
    if (er.secretBranchViolations) secretBranchViolations += er.secretBranchViolations;
    if (er.secretTableViolations) secretTableViolations += er.secretTableViolations;
    if (er.unmaskedAepViolations) unmaskedAepViolations += er.unmaskedAepViolations;
    if (er.unalignedPageCrossingViolations) unalignedPageCrossingViolations += er.unalignedPageCrossingViolations;
    if (er.unscrubbedRegisterViolations) unscrubbedRegisterViolations += er.unscrubbedRegisterViolations;
    if (er.unvalidatedSmcPointerViolations) unvalidatedSmcPointerViolations += er.unvalidatedSmcPointerViolations;
    if (er.worldStateDesyncViolations) worldStateDesyncViolations += er.worldStateDesyncViolations;
  }

  if (
    options.enclave ||
    options.aepLeakage ||
    options.trustzoneSmc ||
    aepLeakageCount > 0 ||
    trustzoneTransitionCount > 0 ||
    enclaveResults.length > 0
  ) {
    summary.enclave = {
      totalEnclaveViolations: aepLeakageCount + trustzoneTransitionCount,
      aepLeakageViolations: aepLeakageCount,
      trustzoneTransitionViolations: trustzoneTransitionCount,
      secretBranchViolations,
      secretTableViolations,
      unmaskedAepViolations,
      unalignedPageCrossingViolations,
      unscrubbedRegisterViolations,
      unvalidatedSmcPointerViolations,
      worldStateDesyncViolations,
      enclaveModel: options.enclaveModel || 'ALL',
    };
  }

  // Quantum Key Distribution (QKD) & Photonic Entropy Source Auditor (M17, M23, M29)
  const qkdResults = ruleManager.getQkdResults();
  const qkdProtocolCount = allFindings.filter((f) => f.ruleId === 'C-SEC-036').length;
  const photonicEntropyCount = allFindings.filter((f) => f.ruleId === 'C-SEC-037').length;
  const reconciliationLeakCount = allFindings.filter((f) => f.ruleId === 'C-SEC-048').length;
  const privacyAmplificationCount = allFindings.filter((f) => f.ruleId === 'C-SEC-049').length;
  const cvQkdLoCount = allFindings.filter((f) => f.ruleId === 'C-SEC-060').length;
  const cvQkdExcessNoiseCount = allFindings.filter((f) => f.ruleId === 'C-SEC-061').length;
  let qberAbortViolations = 0;
  let testBitsLeakViolations = 0;
  let decoyYieldViolations = 0;
  let siftingChannelViolations = 0;
  let missingHealthTestViolations = 0;
  let unconditionedBiasViolations = 0;
  let afterpulseCorrelationViolations = 0;
  let untrackedLeakageViolations = 0;
  let syndromeOverflowViolations = 0;
  let unboundedLoopViolations = 0;
  let timingLeakViolations = 0;
  let insecureSeedViolations = 0;
  let compressionDefectViolations = 0;
  let bufferUnwipedViolations = 0;
  let loIntensityViolations = 0;
  let homodyneSaturationViolations = 0;
  let phaseNoiseCalibrationViolations = 0;
  let excessNoiseThresholdViolations = 0;
  let shotNoiseUnitViolations = 0;
  let unphysicalVarianceViolations = 0;

  for (const qr of qkdResults) {
    if (qr.qberAbortViolations) qberAbortViolations += qr.qberAbortViolations;
    if (qr.testBitsLeakViolations) testBitsLeakViolations += qr.testBitsLeakViolations;
    if (qr.decoyYieldViolations) decoyYieldViolations += qr.decoyYieldViolations;
    if (qr.siftingChannelViolations) siftingChannelViolations += qr.siftingChannelViolations;
    if (qr.missingHealthTestViolations) missingHealthTestViolations += qr.missingHealthTestViolations;
    if (qr.unconditionedBiasViolations) unconditionedBiasViolations += qr.unconditionedBiasViolations;
    if (qr.afterpulseCorrelationViolations) afterpulseCorrelationViolations += qr.afterpulseCorrelationViolations;
    if (qr.untrackedLeakageViolations) untrackedLeakageViolations += qr.untrackedLeakageViolations;
    if (qr.syndromeOverflowViolations) syndromeOverflowViolations += qr.syndromeOverflowViolations;
    if (qr.unboundedLoopViolations) unboundedLoopViolations += qr.unboundedLoopViolations;
    if (qr.timingLeakViolations) timingLeakViolations += qr.timingLeakViolations;
    if (qr.insecureSeedViolations) insecureSeedViolations += qr.insecureSeedViolations;
    if (qr.compressionDefectViolations) compressionDefectViolations += qr.compressionDefectViolations;
    if (qr.bufferUnwipedViolations) bufferUnwipedViolations += qr.bufferUnwipedViolations;
    if (qr.loIntensityViolations) loIntensityViolations += qr.loIntensityViolations;
    if (qr.loIntensityTamperingViolations) loIntensityViolations += qr.loIntensityTamperingViolations;
    if (qr.homodyneSaturationViolations) homodyneSaturationViolations += qr.homodyneSaturationViolations;
    if (qr.detectorSaturationViolations) homodyneSaturationViolations += qr.detectorSaturationViolations;
    if (qr.phaseNoiseCalibrationViolations) phaseNoiseCalibrationViolations += qr.phaseNoiseCalibrationViolations;
    if (qr.phaseNoiseViolations) phaseNoiseCalibrationViolations += qr.phaseNoiseViolations;
    if (qr.excessNoiseThresholdViolations) excessNoiseThresholdViolations += qr.excessNoiseThresholdViolations;
    if (qr.excessNoiseViolations) excessNoiseThresholdViolations += qr.excessNoiseViolations;
    if (qr.shotNoiseUnitViolations) shotNoiseUnitViolations += qr.shotNoiseUnitViolations;
    if (qr.shotNoiseViolations) shotNoiseUnitViolations += qr.shotNoiseViolations;
    if (qr.unphysicalVarianceViolations) unphysicalVarianceViolations += qr.unphysicalVarianceViolations;
    if (qr.secretKeyCapacityViolations) unphysicalVarianceViolations += qr.secretKeyCapacityViolations;
  }

  if (
    options.qkd ||
    options.qberCheck ||
    options.photonicHealth ||
    options.qkdReconciliation ||
    options.privacyAmplification ||
    options.cvQkd ||
    options.loMonitor ||
    options.excessNoise ||
    qkdProtocolCount > 0 ||
    photonicEntropyCount > 0 ||
    reconciliationLeakCount > 0 ||
    privacyAmplificationCount > 0 ||
    cvQkdLoCount > 0 ||
    cvQkdExcessNoiseCount > 0 ||
    qkdResults.length > 0
  ) {
    summary.qkd = {
      totalQkdPhotonicViolations:
        qkdProtocolCount +
        photonicEntropyCount +
        reconciliationLeakCount +
        privacyAmplificationCount +
        cvQkdLoCount +
        cvQkdExcessNoiseCount,
      qkdProtocolViolations: qkdProtocolCount,
      photonicEntropyViolations: photonicEntropyCount,
      reconciliationLeakViolations: reconciliationLeakCount,
      privacyAmplificationViolations: privacyAmplificationCount,
      cvQkdLoViolations: cvQkdLoCount,
      cvQkdLoTamperingViolations: cvQkdLoCount,
      cvQkdExcessNoiseViolations: cvQkdExcessNoiseCount,
      loIntensityTamperingViolations: loIntensityViolations,
      detectorSaturationViolations: homodyneSaturationViolations,
      phaseNoiseViolations: phaseNoiseCalibrationViolations,
      excessNoiseViolations: excessNoiseThresholdViolations,
      shotNoiseViolations: shotNoiseUnitViolations,
      secretKeyCapacityViolations: unphysicalVarianceViolations,
      qberAbortViolations,
      testBitsLeakViolations,
      decoyYieldViolations,
      siftingChannelViolations,
      missingHealthTestViolations,
      unconditionedBiasViolations,
      afterpulseCorrelationViolations,
      untrackedLeakageViolations,
      syndromeOverflowViolations,
      unboundedLoopViolations,
      timingLeakViolations,
      insecureSeedViolations,
      compressionDefectViolations,
      bufferUnwipedViolations,
      loIntensityViolations,
      homodyneSaturationViolations,
      phaseNoiseCalibrationViolations,
      excessNoiseThresholdViolations,
      shotNoiseUnitViolations,
      unphysicalVarianceViolations,
      qkdProtocol: options.qkdProtocol || 'ALL',
    };
  }

  // Formally-Verified Neural Weights & AI Model Sandboxing & Neural Kernel Formal Synthesis (M18, M25)
  const neuralResults = ruleManager.getNeuralResults();
  const tensorDimCount = allFindings.filter((f) => f.ruleId === 'C-SEC-038').length;
  const aiSandboxCount = allFindings.filter((f) => f.ruleId === 'C-SEC-039').length;
  const neuralKernelCount = allFindings.filter((f) => f.ruleId === 'C-SEC-052').length;
  const tensorSandboxCount = allFindings.filter((f) => f.ruleId === 'C-SEC-053').length;
  let tensorDimOverflowViolations = 0;
  let quantizationStrideViolations = 0;
  let adversarialDequantViolations = 0;
  let customOpLoadViolations = 0;
  let hostMemoryEscapeViolations = 0;
  let unrestrictedSyscallViolations = 0;
  let unboundedStrideViolations = 0;
  let unprovenIndexViolations = 0;
  let reductionOverflowViolations = 0;
  let pointerAliasViolations = 0;
  let sharedWorkspaceViolations = 0;
  let sideChannelLeakViolations = 0;

  for (const nr of neuralResults) {
    if (nr.tensorDimOverflowViolations) tensorDimOverflowViolations += nr.tensorDimOverflowViolations;
    if (nr.quantizationStrideViolations) quantizationStrideViolations += nr.quantizationStrideViolations;
    if (nr.adversarialDequantViolations) adversarialDequantViolations += nr.adversarialDequantViolations;
    if (nr.customOpLoadViolations) customOpLoadViolations += nr.customOpLoadViolations;
    if (nr.hostMemoryEscapeViolations) hostMemoryEscapeViolations += nr.hostMemoryEscapeViolations;
    if (nr.unrestrictedSyscallViolations) unrestrictedSyscallViolations += nr.unrestrictedSyscallViolations;
    if (nr.unboundedStrideViolations) unboundedStrideViolations += nr.unboundedStrideViolations;
    if (nr.unprovenIndexViolations) unprovenIndexViolations += nr.unprovenIndexViolations;
    if (nr.reductionOverflowViolations) reductionOverflowViolations += nr.reductionOverflowViolations;
    if (nr.pointerAliasViolations) pointerAliasViolations += nr.pointerAliasViolations;
    if (nr.sharedWorkspaceViolations) sharedWorkspaceViolations += nr.sharedWorkspaceViolations;
    if (nr.sideChannelLeakViolations) sideChannelLeakViolations += nr.sideChannelLeakViolations;
  }

  if (
    options.neural ||
    options.tensorOverflow ||
    options.aiSandbox ||
    options.neuralKernel ||
    options.tensorSandbox ||
    tensorDimCount > 0 ||
    aiSandboxCount > 0 ||
    neuralKernelCount > 0 ||
    tensorSandboxCount > 0 ||
    neuralResults.length > 0
  ) {
    summary.neural = {
      totalNeuralAiViolations: tensorDimCount + aiSandboxCount + neuralKernelCount + tensorSandboxCount,
      tensorDimViolations: tensorDimCount,
      aiSandboxViolations: aiSandboxCount,
      neuralKernelViolations: neuralKernelCount,
      tensorSandboxViolations: tensorSandboxCount,
      tensorDimOverflowViolations,
      quantizationStrideViolations,
      adversarialDequantViolations,
      customOpLoadViolations,
      hostMemoryEscapeViolations,
      unrestrictedSyscallViolations,
      unboundedStrideViolations,
      unprovenIndexViolations,
      reductionOverflowViolations,
      pointerAliasViolations,
      sharedWorkspaceViolations,
      sideChannelLeakViolations,
      aiFramework: options.aiFramework || 'ALL',
    };
  }

  // Microcode Hardware Fault & BootROM Glitch Subsystem (M19)
  const microcodeResults = ruleManager.getMicrocodeResults();
  const microcodeFaultCount = allFindings.filter((f) => f.ruleId === 'C-SEC-040').length;
  const bootromGlitchCount = allFindings.filter((f) => f.ruleId === 'C-SEC-041').length;
  let instructionSkipSusceptible = 0;
  let voltageDroopSusceptible = 0;
  let serializationOmissions = 0;
  let unprotectedMsrSequences = 0;
  let singleCheckGates = 0;
  let unprotectedFuseLoops = 0;
  let trivialStatusVariables = 0;
  let missingTemporalJitter = 0;
  let glitchVulnerabilityScore = 0.0;
  let detectedMicrocodeArch = options.microcodeArch || 'GENERIC_HW';

  for (const mr of microcodeResults) {
    if (mr.instructionSkipSusceptible) instructionSkipSusceptible += mr.instructionSkipSusceptible;
    if (mr.voltageDroopSusceptible) voltageDroopSusceptible += mr.voltageDroopSusceptible;
    if (mr.serializationOmissions) serializationOmissions += mr.serializationOmissions;
    if (mr.unprotectedMsrSequences) unprotectedMsrSequences += mr.unprotectedMsrSequences;
    if (mr.singleCheckGates) singleCheckGates += mr.singleCheckGates;
    if (mr.unprotectedFuseLoops) unprotectedFuseLoops += mr.unprotectedFuseLoops;
    if (mr.trivialStatusVariables) trivialStatusVariables += mr.trivialStatusVariables;
    if (mr.missingTemporalJitter) missingTemporalJitter += mr.missingTemporalJitter;
    if (mr.glitchVulnerabilityScore !== undefined && mr.glitchVulnerabilityScore > glitchVulnerabilityScore) {
      glitchVulnerabilityScore = mr.glitchVulnerabilityScore;
    }
    if (mr.detectedArch && mr.detectedArch !== 'GENERIC_HW') {
      detectedMicrocodeArch = mr.detectedArch;
    }
  }

  if (
    options.microcode ||
    options.microcodeFuzz ||
    options.bootromGlitch ||
    microcodeFaultCount > 0 ||
    bootromGlitchCount > 0 ||
    microcodeResults.length > 0
  ) {
    summary.microcode = {
      totalMicrocodeBootromViolations: microcodeFaultCount + bootromGlitchCount,
      microcodeFaultViolations: microcodeFaultCount,
      bootromGlitchViolations: bootromGlitchCount,
      instructionSkipSusceptible,
      voltageDroopSusceptible,
      serializationOmissions,
      unprotectedMsrSequences,
      singleCheckGates,
      unprotectedFuseLoops,
      trivialStatusVariables,
      missingTemporalJitter,
      glitchVulnerabilityScore,
      detectedArch: detectedMicrocodeArch,
    };
  }

  // Heterogeneous Compute & GPU Shader Memory Bounds Subsystem (M20)
  const gpuResults = ruleManager.getGpuResults();
  const gpuBoundsCount = allFindings.filter((f) => f.ruleId === 'C-SEC-042').length;
  const subgroupLeakCount = allFindings.filter((f) => f.ruleId === 'C-SEC-043').length;
  let detectedGpuFramework = options.gpuFramework || 'GENERIC_GPU';
  let sharedBoundsOverflows = 0;
  let unsynchronizedSharedHazards = 0;
  let bankConflictHazards = 0;
  let uninitializedRemnants = 0;
  let crossThreadLeaks = 0;
  let deviceBufferNonZeroized = 0;

  for (const gr of gpuResults) {
    if (gr.framework && gr.framework !== 'GENERIC_GPU') {
      detectedGpuFramework = gr.framework;
    }
    if (gr.sharedBoundsOverflows) sharedBoundsOverflows += gr.sharedBoundsOverflows;
    if (gr.unsynchronizedSharedHazards) unsynchronizedSharedHazards += gr.unsynchronizedSharedHazards;
    if (gr.bankConflictHazards) bankConflictHazards += gr.bankConflictHazards;
    if (gr.uninitializedRemnants) uninitializedRemnants += gr.uninitializedRemnants;
    if (gr.crossThreadLeaks) crossThreadLeaks += gr.crossThreadLeaks;
    if (gr.deviceBufferNonZeroized) deviceBufferNonZeroized += gr.deviceBufferNonZeroized;
  }

  if (
    options.gpu ||
    options.gpuBounds ||
    options.subgroupLeak ||
    gpuBoundsCount > 0 ||
    subgroupLeakCount > 0 ||
    gpuResults.length > 0
  ) {
    summary.gpu = {
      totalGpuViolations: gpuBoundsCount + subgroupLeakCount,
      gpuBoundsViolations: gpuBoundsCount,
      subgroupLeakViolations: subgroupLeakCount,
      sharedBoundsOverflows,
      unsynchronizedSharedHazards,
      bankConflictHazards,
      uninitializedRemnants,
      crossThreadLeaks,
      deviceBufferNonZeroized,
      detectedFramework: detectedGpuFramework,
    };
  }

  // Cryptographic Zero-Knowledge Circuit & Constraint Subsystem (M21)
  const zkResults = ruleManager.getZkResults();
  const zkConstraintCount = allFindings.filter((f) => f.ruleId === 'C-SEC-044').length;
  const witnessSoundnessCount = allFindings.filter((f) => f.ruleId === 'C-SEC-045').length;
  let detectedZkFramework = options.zkFramework || 'GENERIC_ZK';
  let underconstrainedDivisions = 0;
  let unconstrainedGates = 0;
  let highDegreeOverflows = 0;
  let witnessConstraintDesyncs = 0;
  let unconstrainedPrivateSignals = 0;
  let unsoundWitnessBranches = 0;

  for (const zr of zkResults) {
    if (zr.framework && zr.framework !== 'GENERIC_ZK') {
      detectedZkFramework = zr.framework;
    }
    if (zr.underconstrainedDivisions) underconstrainedDivisions += zr.underconstrainedDivisions;
    if (zr.unconstrainedGates) unconstrainedGates += zr.unconstrainedGates;
    if (zr.highDegreeOverflows) highDegreeOverflows += zr.highDegreeOverflows;
    if (zr.witnessConstraintDesyncs) witnessConstraintDesyncs += zr.witnessConstraintDesyncs;
    if (zr.unconstrainedPrivateSignals) unconstrainedPrivateSignals += zr.unconstrainedPrivateSignals;
    if (zr.unsoundWitnessBranches) unsoundWitnessBranches += zr.unsoundWitnessBranches;
  }

  if (
    options.zk ||
    options.zkConstraints ||
    options.witnessSoundness ||
    zkConstraintCount > 0 ||
    witnessSoundnessCount > 0 ||
    zkResults.length > 0
  ) {
    summary.zk = {
      totalZkViolations: zkConstraintCount + witnessSoundnessCount,
      zkConstraintViolations: zkConstraintCount,
      witnessSoundnessViolations: witnessSoundnessCount,
      underconstrainedDivisions,
      unconstrainedGates,
      highDegreeOverflows,
      witnessConstraintDesyncs,
      unconstrainedPrivateSignals,
      unsoundWitnessBranches,
      detectedFramework: detectedZkFramework,
    };
  }

  // Hardware Root-of-Trust SPI/I3C Bus & TPM 2.0 Command State Subsystem (M26)
  const rotResults = ruleManager.getRotResults();
  const busInterceptionCount = allFindings.filter((f) => f.ruleId === 'C-SEC-054').length;
  const tpmStateCount = allFindings.filter((f) => f.ruleId === 'C-SEC-055').length;
  let unencryptedTransferViolations = 0;
  let missingHmacAuthViolations = 0;
  let commandReplayViolations = 0;
  let physicalTamperViolations = 0;
  let staleQuoteNonceViolations = 0;
  let commandSequenceDesyncViolations = 0;
  let policyAuthorizeUnverifiedViolations = 0;
  let handleLeakViolations = 0;
  let detectedRotProtocol = options.rotProtocol || 'ALL';

  for (const rr of rotResults) {
    if (rr.detectedProtocol && rr.detectedProtocol !== 'GENERIC_BUS') {
      detectedRotProtocol = rr.detectedProtocol;
    }
    if (rr.unencryptedTransferViolations) unencryptedTransferViolations += rr.unencryptedTransferViolations;
    if (rr.missingHmacAuthViolations) missingHmacAuthViolations += rr.missingHmacAuthViolations;
    if (rr.commandReplayViolations) commandReplayViolations += rr.commandReplayViolations;
    if (rr.physicalTamperViolations) physicalTamperViolations += rr.physicalTamperViolations;
    if (rr.staleQuoteNonceViolations) staleQuoteNonceViolations += rr.staleQuoteNonceViolations;
    if (rr.commandSequenceDesyncViolations) commandSequenceDesyncViolations += rr.commandSequenceDesyncViolations;
    if (rr.policyAuthorizeUnverifiedViolations) policyAuthorizeUnverifiedViolations += rr.policyAuthorizeUnverifiedViolations;
    if (rr.handleLeakViolations) handleLeakViolations += rr.handleLeakViolations;
  }

  if (
    options.rot ||
    options.busCrypto ||
    options.tpmState ||
    busInterceptionCount > 0 ||
    tpmStateCount > 0 ||
    rotResults.length > 0
  ) {
    summary.rot = {
      totalRotViolations: busInterceptionCount + tpmStateCount,
      busInterceptionViolations: busInterceptionCount,
      tpmStateViolations: tpmStateCount,
      unencryptedTransferViolations,
      missingHmacAuthViolations,
      commandReplayViolations,
      physicalTamperViolations,
      staleQuoteNonceViolations,
      commandSequenceDesyncViolations,
      policyAuthorizeUnverifiedViolations,
      handleLeakViolations,
      rotProtocol: detectedRotProtocol,
    };
  }

  // Stateful Hash-Based Signature LMS/XMSS Subsystem (M27)
  const shsResults = ruleManager.getShsResults();
  const otsKeyReuseCount = allFindings.filter((f) => f.ruleId === 'C-SEC-056').length;
  const statePersistenceCount = allFindings.filter((f) => f.ruleId === 'C-SEC-057').length;
  let otsKeyReuseViolations = 0;
  let counterExhaustionViolations = 0;
  let parameterMismatchViolations = 0;
  let staticSigningIndexViolations = 0;
  let statePersistenceOmissionViolations = 0;
  let nonAtomicFlushViolations = 0;
  let concurrentSigningRaceViolations = 0;
  let preCommitViolations = 0;
  let detectedShsScheme = options.shsScheme || 'ALL';

  for (const sr of shsResults) {
    if (sr.detectedScheme && sr.detectedScheme !== 'GENERIC_SHS') {
      detectedShsScheme = sr.detectedScheme;
    }
    if (sr.otsKeyReuseViolations) otsKeyReuseViolations += sr.otsKeyReuseViolations;
    if (sr.counterExhaustionViolations) counterExhaustionViolations += sr.counterExhaustionViolations;
    if (sr.parameterMismatchViolations) parameterMismatchViolations += sr.parameterMismatchViolations;
    if (sr.staticSigningIndexViolations) staticSigningIndexViolations += sr.staticSigningIndexViolations;
    if (sr.statePersistenceOmissionViolations) statePersistenceOmissionViolations += sr.statePersistenceOmissionViolations;
    if (sr.nonAtomicFlushViolations) nonAtomicFlushViolations += sr.nonAtomicFlushViolations;
    if (sr.concurrentSigningRaceViolations) concurrentSigningRaceViolations += sr.concurrentSigningRaceViolations;
    if (sr.preCommitViolations) preCommitViolations += sr.preCommitViolations;
  }

  if (
    options.shs ||
    options.otsReuse ||
    options.statePersistence ||
    otsKeyReuseCount > 0 ||
    statePersistenceCount > 0 ||
    shsResults.length > 0
  ) {
    summary.shs = {
      totalShsViolations: otsKeyReuseCount + statePersistenceCount,
      otsKeyReuseViolations: otsKeyReuseCount,
      statePersistenceViolations: statePersistenceCount,
      counterExhaustionViolations,
      parameterMismatchViolations,
      staticSigningIndexViolations,
      statePersistenceOmissionViolations,
      nonAtomicFlushViolations,
      concurrentSigningRaceViolations,
      preCommitViolations,
      shsScheme: detectedShsScheme,
    };
  }

  // PCIe CXL Coherent Memory & Link Encryption Subsystem (M28)
  const cxlResults = ruleManager.getCxlResults();
  const cacheInvalidationCount = allFindings.filter((f) => f.ruleId === 'C-SEC-058').length;
  const pcieIdeKeyDesyncCount = allFindings.filter((f) => f.ruleId === 'C-SEC-059').length;
  let invalidationOmissionViolations = 0;
  let staleDirectoryLeakViolations = 0;
  let biasFlipRaceViolations = 0;
  let speculativePollutionViolations = 0;
  let keyRenegotiationRaceViolations = 0;
  let unencryptedSidebandViolations = 0;
  let streamIdDesyncViolations = 0;
  let macVerificationBypassViolations = 0;
  let detectedCxlProtocol = options.cxlProtocol || 'ALL';

  for (const cr of cxlResults) {
    if (cr.invalidationOmissions) invalidationOmissionViolations += cr.invalidationOmissions;
    if (cr.staleDirectoryLeaks) staleDirectoryLeakViolations += cr.staleDirectoryLeaks;
    if (cr.biasFlipRaces) biasFlipRaceViolations += cr.biasFlipRaces;
    if (cr.speculativePollutions) speculativePollutionViolations += cr.speculativePollutions;
    if (cr.keyRenegotiationRaces) keyRenegotiationRaceViolations += cr.keyRenegotiationRaces;
    if (cr.unencryptedSidebandViolations) unencryptedSidebandViolations += cr.unencryptedSidebandViolations;
    if (cr.streamIdDesyncs) streamIdDesyncViolations += cr.streamIdDesyncs;
    if (cr.macVerificationBypasses) macVerificationBypassViolations += cr.macVerificationBypasses;
  }

  if (
    options.cxl ||
    options.cxlCache ||
    options.pcieIde ||
    cacheInvalidationCount > 0 ||
    pcieIdeKeyDesyncCount > 0 ||
    cxlResults.length > 0
  ) {
    summary.cxl = {
      totalCxlViolations: cacheInvalidationCount + pcieIdeKeyDesyncCount,
      cacheInvalidationViolations: cacheInvalidationCount,
      pcieIdeKeyDesyncViolations: pcieIdeKeyDesyncCount,
      invalidationOmissionViolations,
      staleDirectoryLeakViolations,
      biasFlipRaceViolations,
      speculativePollutionViolations,
      keyRenegotiationRaceViolations,
      unencryptedSidebandViolations,
      streamIdDesyncViolations,
      macVerificationBypassViolations,
      cxlProtocol: detectedCxlProtocol,
    };
  }

  // Silicon Die-to-Die UCIe Chiplet Interconnect Encryption & Die Attestation Subsystem (M30)
  const ucieResults = ruleManager.getUcieResults();
  const ucieLinkCount = allFindings.filter((f) => f.ruleId === 'C-SEC-062').length;
  const dieAttestationCount = allFindings.filter((f) => f.ruleId === 'C-SEC-063').length;
  let unencryptedTransmits = 0;
  let epochRolloverExhaustions = 0;
  let replayOmissions = 0;
  let macVerificationBypasses = 0;
  let attestationBypasses = 0;
  let apertureOmissions = 0;
  let debugUnlockExposures = 0;
  let detectedUcieProtocol = options.ucieProtocol || 'ALL';

  for (const ur of ucieResults) {
    if (ur.unencryptedTransmits) unencryptedTransmits += ur.unencryptedTransmits;
    if (ur.epochRolloverExhaustions) epochRolloverExhaustions += ur.epochRolloverExhaustions;
    if (ur.replayOmissions) replayOmissions += ur.replayOmissions;
    if (ur.macVerificationBypasses) macVerificationBypasses += ur.macVerificationBypasses;
    if (ur.attestationBypasses) attestationBypasses += ur.attestationBypasses;
    if (ur.apertureOmissions) apertureOmissions += ur.apertureOmissions;
    if (ur.debugUnlockExposures) debugUnlockExposures += ur.debugUnlockExposures;
  }

  if (
    options.ucie ||
    options.ucieLink ||
    options.dieAttestation ||
    ucieLinkCount > 0 ||
    dieAttestationCount > 0 ||
    ucieResults.length > 0
  ) {
    summary.ucie = {
      totalUcieViolations: ucieLinkCount + dieAttestationCount,
      ucieLinkViolations: ucieLinkCount,
      dieAttestationViolations: dieAttestationCount,
      unencryptedTransmits,
      epochRolloverExhaustions,
      replayOmissions,
      macVerificationBypasses,
      attestationBypasses,
      apertureOmissions,
      debugUnlockExposures,
      ucieProtocol: detectedUcieProtocol,
    };
  }

  // Autonomous Neuromorphic Synaptic Spike Weight Invariant & Analog Memristor Drift Subsystem (M31)
  const neuromorphicResults = ruleManager.getNeuromorphicResults();
  const spikeCount = allFindings.filter((f) => f.ruleId === 'C-SEC-064').length;
  const memristorCount = allFindings.filter((f) => f.ruleId === 'C-SEC-065').length;
  let potentialOverflows = 0;
  let refractoryBypasses = 0;
  let resetOmissions = 0;
  let quantizationOverflows = 0;
  let driftUnchecked = 0;
  let ratioCollapses = 0;
  let writeVerifyOmissions = 0;
  let stdpUnbounded = 0;
  let detectedNeuromorphicModel = options.neuromorphicModel || 'ALL';

  for (const nr of neuromorphicResults) {
    if (nr.potentialOverflows) potentialOverflows += nr.potentialOverflows;
    if (nr.refractoryBypasses) refractoryBypasses += nr.refractoryBypasses;
    if (nr.resetOmissions) resetOmissions += nr.resetOmissions;
    if (nr.quantizationOverflows) quantizationOverflows += nr.quantizationOverflows;
    if (nr.driftUnchecked) driftUnchecked += nr.driftUnchecked;
    if (nr.ratioCollapses) ratioCollapses += nr.ratioCollapses;
    if (nr.writeVerifyOmissions) writeVerifyOmissions += nr.writeVerifyOmissions;
    if (nr.stdpUnbounded) stdpUnbounded += nr.stdpUnbounded;
  }

  if (
    options.neuromorphic ||
    options.spikeOverflow ||
    options.memristorDrift ||
    spikeCount > 0 ||
    memristorCount > 0 ||
    neuromorphicResults.length > 0
  ) {
    summary.neuromorphic = {
      totalNeuromorphicViolations: spikeCount + memristorCount,
      spikeViolations: spikeCount,
      memristorViolations: memristorCount,
      potentialOverflows,
      refractoryBypasses,
      resetOmissions,
      quantizationOverflows,
      driftUnchecked,
      ratioCollapses,
      writeVerifyOmissions,
      stdpUnbounded,
      neuromorphicModel: detectedNeuromorphicModel,
    };
  }

  const result = {
    findings: allFindings,
    sastFindings,
    scaFindings,
    allFindings,
    summary,
  };

  if (formalProofs.length > 0 || options.formal) {
    result.formalProofs = formalProofs;
  }
  if (fuzzResults.length > 0 || options.fuzz) {
    result.fuzzResults = fuzzResults;
  }
  if (hardwareResults.length > 0 || options.hardware || options.mte || options.cheri) {
    result.hardwareResults = hardwareResults;
  }
  if (synthesizedPatches.length > 0 || options.patch) {
    result.synthesizedPatches = synthesizedPatches;
    result.patchManager = patchManager;
  }
  if (speculationResults.length > 0 || options.speculation) {
    result.speculationResults = speculationResults;
  }
  if (ebpfResults.length > 0 || options.ebpf) {
    result.ebpfResults = ebpfResults;
  }
  if (cryptoResults.length > 0 || options.crypto || options.constantTime || options.faultInjection) {
    result.cryptoResults = cryptoResults;
  }
  if (confidentialResults.length > 0 || options.confidential || options.pageState || options.attestation || options.cloaking || options.memoryCloaking || options.gpaAliasing || options.enclavePf) {
    result.confidentialResults = confidentialResults;
  }
  if (pqcResults.length > 0 || options.pqc || options.pqcMigration || options.latticeNtt) {
    result.pqcResults = pqcResults;
  }
  if (enclaveResults.length > 0 || options.enclave || options.aepLeakage || options.trustzoneSmc) {
    result.enclaveResults = enclaveResults;
  }
  if (qkdResults.length > 0 || options.qkd || options.qberCheck || options.photonicHealth || options.qkdReconciliation || options.privacyAmplification || options.cvQkd || options.loMonitor || options.excessNoise) {
    result.qkdResults = qkdResults;
  }
  if (neuralResults.length > 0 || options.neural || options.tensorOverflow || options.aiSandbox) {
    result.neuralResults = neuralResults;
  }
  if (microcodeResults.length > 0 || options.microcode || options.microcodeFuzz || options.bootromGlitch) {
    result.microcodeResults = microcodeResults;
  }
  if (gpuResults.length > 0 || options.gpu || options.gpuBounds || options.subgroupLeak) {
    result.gpuResults = gpuResults;
  }
  if (zkResults.length > 0 || options.zk || options.zkConstraints || options.witnessSoundness) {
    result.zkResults = zkResults;
  }
  if (rotResults.length > 0 || options.rot || options.busCrypto || options.tpmState) {
    result.rotResults = rotResults;
  }
  if (shsResults.length > 0 || options.shs || options.otsReuse || options.statePersistence) {
    result.shsResults = shsResults;
  }
  if (cxlResults.length > 0 || options.cxl || options.cxlCache || options.pcieIde) {
    result.cxlResults = cxlResults;
  }
  if (ucieResults.length > 0 || options.ucie || options.ucieLink || options.dieAttestation) {
    result.ucieResults = ucieResults;
  }
  if (neuromorphicResults.length > 0 || options.neuromorphic || options.spikeOverflow || options.memristorDrift) {
    result.neuromorphicResults = neuromorphicResults;
  }
  if (irModule) result.irModule = irModule;
  if (wasmModule) result.wasmModule = wasmModule;
  if (options.callGraph) {
    result.callGraph = callGraph;
  }

  return result;
}

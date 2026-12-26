// Enterprise Multi-Target Binary & Intermediate Representation (IR) Symbol Cross-Verifier
// Cross-correlates source AST findings against compiled LLVM IR and WebAssembly binaries
// Pure Node.js ESM architecture - zero external runtime dependencies

import { auditLlvmIr } from './llvm_ir_parser.mjs';
import { auditWasm } from './wasm_parser.mjs';

export const CrossVerifyStatus = {
  CONFIRMED_IN_IR: 'CONFIRMED_IN_IR',
  OPTIMIZED_OUT_IN_IR: 'OPTIMIZED_OUT_IN_IR',
  TRANSFORMED_IN_IR: 'TRANSFORMED_IN_IR',
  SOURCE_ONLY: 'SOURCE_ONLY',
  BINARY_ONLY: 'BINARY_ONLY',
};

export class SymbolCrossVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Cross-verify source AST findings with LLVM IR and/or WebAssembly modules.
   * @param {object[]} sastFindings
   * @param {object} [irModule]
   * @param {object} [wasmModule]
   * @returns {{ findings: object[], summary: object }}
   */
  crossVerify(sastFindings = [], irModule = null, wasmModule = null) {
    const verifiedFindings = [];
    let confirmedCount = 0;
    let optimizedOutCount = 0;
    let sourceOnlyCount = 0;

    // Build symbol index from LLVM IR
    const irFunctions = irModule ? irModule.functions : new Map();
    const isBitcode = irModule?.isBitcode || false;
    const irImports = irModule?.imports || [];

    // Build symbol index from WebAssembly
    const wasmExports = new Map();
    const wasmImports = new Map();
    if (wasmModule) {
      for (const exp of wasmModule.exports || []) {
        wasmExports.set(exp.name, exp);
        if (exp.name.startsWith('_')) wasmExports.set(exp.name.slice(1), exp);
      }
      for (const imp of wasmModule.imports || []) {
        wasmImports.set(imp.field, imp);
      }
    }

    // 1. Cross-audit AST findings against binary/IR symbols
    for (const finding of sastFindings) {
      const cloned = { ...finding };
      const funcName = finding.function || this._guessFunctionName(finding);

      let verification = {
        status: CrossVerifyStatus.SOURCE_ONLY,
        confidence: 0.8,
        retainedInBinary: null,
        target: null,
        symbol: funcName || null,
        detail: 'Source AST finding without compiled IR/binary correlation.',
      };

      if (irModule) {
        verification.target = isBitcode ? 'LLVM_BITCODE' : 'LLVM_IR';

        if (funcName) {
          const matchedIrFunc = this._findIrFunction(irFunctions, funcName);

          if (!matchedIrFunc) {
            // Function was stripped, inlined, or eliminated by dead code elimination in IR
            verification = {
              status: CrossVerifyStatus.OPTIMIZED_OUT_IN_IR,
              confidence: 0.2,
              retainedInBinary: false,
              target: verification.target,
              symbol: funcName,
              detail: `Function '${funcName}' was eliminated by compiler dead code elimination or inlined in LLVM IR. Physical runtime risk is mitigated.`,
            };
            optimizedOutCount++;
          } else {
            // Function is retained in IR. Check if the vulnerable pattern is present
            const ruleId = finding.ruleId || '';
            const patternCheck = this._verifyPatternInIr(matchedIrFunc, ruleId);

            if (patternCheck.confirmed) {
              verification = {
                status: CrossVerifyStatus.CONFIRMED_IN_IR,
                confidence: 1.0,
                retainedInBinary: true,
                target: verification.target,
                symbol: funcName,
                detail: `Physical vulnerability retained in compiled LLVM IR function '@${matchedIrFunc.name}': ${patternCheck.detail}`,
              };
              confirmedCount++;
            } else if (patternCheck.transformed) {
              verification = {
                status: CrossVerifyStatus.TRANSFORMED_IN_IR,
                confidence: 0.5,
                retainedInBinary: false,
                target: verification.target,
                symbol: funcName,
                detail: `Function '@${matchedIrFunc.name}' retained in IR, but vulnerable pattern was lowered or transformed: ${patternCheck.detail}`,
              };
            } else {
              // Function is in IR, but the vulnerable instruction was optimized away
              verification = {
                status: CrossVerifyStatus.OPTIMIZED_OUT_IN_IR,
                confidence: 0.25,
                retainedInBinary: false,
                target: verification.target,
                symbol: funcName,
                detail: `Function '@${matchedIrFunc.name}' is present in LLVM IR, but vulnerable instruction was evaluated or optimized away.`,
              };
              optimizedOutCount++;
            }
          }
        } else if (isBitcode) {
          // Bitcode symbol match by dangerous imports
          const ruleId = finding.ruleId || '';
          if (ruleId === 'C-SEC-001' && irImports.includes('strcpy')) {
            verification = {
              status: CrossVerifyStatus.CONFIRMED_IN_IR,
              confidence: 0.95,
              retainedInBinary: true,
              target: 'LLVM_BITCODE',
              symbol: 'strcpy',
              detail: 'Dangerous symbol @strcpy confirmed imported in LLVM bitcode.',
            };
            confirmedCount++;
          } else if (ruleId === 'C-SEC-006' && irImports.includes('system')) {
            verification = {
              status: CrossVerifyStatus.CONFIRMED_IN_IR,
              confidence: 0.95,
              retainedInBinary: true,
              target: 'LLVM_BITCODE',
              symbol: 'system',
              detail: 'Dangerous symbol @system confirmed imported in LLVM bitcode.',
            };
            confirmedCount++;
          }
        }
      } else if (wasmModule) {
        verification.target = 'WASM';
        if (funcName) {
          const hasExport = wasmExports.has(funcName);
          const ruleId = finding.ruleId || '';
          let hasDangerousImport = false;
          if (ruleId === 'C-SEC-001' && (wasmImports.has('strcpy') || wasmImports.has('sprintf'))) {
            hasDangerousImport = true;
          } else if (ruleId === 'C-SEC-006' && (wasmImports.has('system') || wasmImports.has('popen'))) {
            hasDangerousImport = true;
          }

          if (hasExport || hasDangerousImport) {
            verification = {
              status: CrossVerifyStatus.CONFIRMED_IN_IR,
              confidence: 0.95,
              retainedInBinary: true,
              target: 'WASM',
              symbol: funcName,
              detail: `Exported symbol '${funcName}' or dangerous runtime import confirmed in WebAssembly binary.`,
            };
            confirmedCount++;
          } else {
            verification = {
              status: CrossVerifyStatus.OPTIMIZED_OUT_IN_IR,
              confidence: 0.3,
              retainedInBinary: false,
              target: 'WASM',
              symbol: funcName,
              detail: `Symbol '${funcName}' is not exported and not visible in WebAssembly symbol table (likely dead-code stripped).`,
            };
            optimizedOutCount++;
          }
        }
      } else {
        sourceOnlyCount++;
      }

      cloned.crossVerification = verification;
      verifiedFindings.push(cloned);
    }

    // 2. Discover IR-only and Wasm-only findings
    let irFindings = [];
    if (irModule) {
      irFindings = auditLlvmIr(irModule, this.options);
      for (const irF of irFindings) {
        irF.crossVerification = {
          status: CrossVerifyStatus.BINARY_ONLY,
          confidence: 1.0,
          retainedInBinary: true,
          target: irModule.isBitcode ? 'LLVM_BITCODE' : 'LLVM_IR',
          symbol: irF.function || null,
          detail: 'Directly detected in compiled LLVM IR/Bitcode intermediate representation.',
        };
        verifiedFindings.push(irF);
      }
    }

    let wasmFindings = [];
    if (wasmModule) {
      wasmFindings = auditWasm(wasmModule, this.options);
      for (const wF of wasmFindings) {
        wF.crossVerification = {
          status: CrossVerifyStatus.BINARY_ONLY,
          confidence: 1.0,
          retainedInBinary: true,
          target: 'WASM',
          symbol: wF.function || null,
          detail: 'Directly detected in WebAssembly binary container and linear memory definitions.',
        };
        verifiedFindings.push(wF);
      }
    }

    const binaryOnlyCount = irFindings.length + wasmFindings.length;

    const summary = {
      totalAudited: verifiedFindings.length,
      confirmedInIr: confirmedCount,
      optimizedOutInIr: optimizedOutCount,
      sourceOnly: sourceOnlyCount,
      binaryOnly: binaryOnlyCount,
      irFindingsCount: irFindings.length,
      wasmFindingsCount: wasmFindings.length,
    };

    return {
      findings: verifiedFindings,
      summary,
    };
  }

  _findIrFunction(functionsMap, name) {
    if (!functionsMap) return null;
    if (functionsMap.has(name)) return functionsMap.get(name);
    if (functionsMap.has(`_${name}`)) return functionsMap.get(`_${name}`);

    // Try demangled or suffix match
    for (const [fnName, fnObj] of functionsMap.entries()) {
      if (fnName.includes(name)) return fnObj;
    }
    return null;
  }

  _verifyPatternInIr(irFunc, ruleId) {
    if (!irFunc.instructions) return { confirmed: false, transformed: false };

    // C-SEC-001: Buffer overflow (strcpy, sprintf, gets)
    if (ruleId === 'C-SEC-001') {
      const call = irFunc.calls?.find((c) => ['strcpy', 'sprintf', 'gets', 'strcat'].includes(c.callee));
      if (call) {
        return { confirmed: true, detail: `Instruction line ${call.line}: call to @${call.callee}` };
      }
      const memcpyCall = irFunc.calls?.find((c) => c.callee?.includes('memcpy'));
      if (memcpyCall) {
        return { transformed: true, detail: `Compiler replaced call with bounded @${memcpyCall.callee}` };
      }
      return { confirmed: false };
    }

    // C-SEC-002: Use-After-Free & C-SEC-003: Double Free
    if (ruleId === 'C-SEC-002' || ruleId === 'C-SEC-003') {
      const freeCall = irFunc.calls?.find((c) => c.callee === 'free' || c.callee?.includes('_free'));
      if (freeCall) {
        return { confirmed: true, detail: `Call to @free retained at line ${freeCall.line}` };
      }
      return { confirmed: false };
    }

    // C-SEC-004: Format String
    if (ruleId === 'C-SEC-004') {
      const printCall = irFunc.calls?.find((c) => ['printf', 'sprintf', 'fprintf', 'syslog'].includes(c.callee));
      if (printCall) {
        return { confirmed: true, detail: `Call to @${printCall.callee} retained at line ${printCall.line}` };
      }
      return { confirmed: false };
    }

    // C-SEC-006: Command Injection
    if (ruleId === 'C-SEC-006') {
      const sysCall = irFunc.calls?.find((c) => c.callee === 'system' || c.callee === 'popen');
      if (sysCall) {
        return { confirmed: true, detail: `Call to @${sysCall.callee} retained at line ${sysCall.line}` };
      }
      return { confirmed: false };
    }

    // Default: If function exists in IR, check if any instruction exists
    if (irFunc.instructions.length > 0) {
      return { confirmed: true, detail: `${irFunc.instructions.length} IR instructions generated in function body` };
    }

    return { confirmed: false };
  }

  _guessFunctionName(finding) {
    if (finding.function) return finding.function;
    const desc = finding.message || finding.description || '';
    const m = desc.match(/in function ['`"]?([a-zA-Z0-9_]+)['`"]?/i);
    return m ? m[1] : null;
  }
}

export function crossVerifyFindings(sastFindings, irModule, wasmModule, options) {
  const verifier = new SymbolCrossVerifier(options);
  return verifier.crossVerify(sastFindings, irModule, wasmModule);
}

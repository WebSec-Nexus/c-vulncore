// Enterprise LLVM IR (Text .ll & Bitcode .bc) Memory Flow Parser & Security Auditor
// Pure Node.js ESM architecture - zero external runtime dependencies

import fs from 'node:fs';
import { calculateCvss31 } from '../cvss/cvss_calculator.mjs';

/**
 * Standard LLVM Bitcode Magic Numbers
 * Standard bitcode file starts with 'BC' followed by 0xc0 0xde (0xdec04342)
 * Bitcode wrapper starts with 0x0B17C0DE
 */
const LLVM_BITCODE_MAGIC = Buffer.from([0x42, 0x43, 0xc0, 0xde]);
const LLVM_WRAPPER_MAGIC = Buffer.from([0xde, 0xc0, 0x17, 0x0b]);

export function isBitcodeBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return false;
  return (
    (buf[0] === 0x42 && buf[1] === 0x43 && buf[2] === 0xc0 && buf[3] === 0xde) ||
    (buf[0] === 0xde && buf[1] === 0xc0 && buf[2] === 0x17 && buf[3] === 0x0b)
  );
}

export class LlvmIrParser {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Parse LLVM IR text or binary bitcode buffer.
   * @param {string|Buffer} input
   * @param {string} filePath
   * @returns {object} Module representation
   */
  parse(input, filePath = 'anonymous.ll') {
    if (Buffer.isBuffer(input) && isBitcodeBuffer(input)) {
      return this._parseBitcode(input, filePath);
    }

    const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input);
    return this._parseTextIr(text, filePath);
  }

  _parseBitcode(buffer, filePath) {
    const isWrapper = buffer[0] === 0xde && buffer[1] === 0xc0;
    let offset = isWrapper ? 20 : 4; // Skip wrapper header (20 bytes) or magic (4 bytes)
    
    // Extract readable strings and symbol hints from bitcode bitstream
    const strings = [];
    const minLen = 4;
    let currentStr = '';
    for (let i = offset; i < buffer.length; i++) {
      const b = buffer[i];
      if (b >= 32 && b <= 126) {
        currentStr += String.fromCharCode(b);
      } else {
        if (currentStr.length >= minLen) {
          strings.push(currentStr);
        }
        currentStr = '';
      }
    }
    if (currentStr.length >= minLen) strings.push(currentStr);

    const functions = new Map();
    const imports = new Set();
    const dangerousCalls = [];

    const KNOWN_DANGEROUS = ['strcpy', 'sprintf', 'gets', 'system', 'popen', 'strcat', 'free', 'malloc'];
    for (const s of strings) {
      for (const fn of KNOWN_DANGEROUS) {
        if (s.includes(fn)) {
          dangerousCalls.push(fn);
          imports.add(fn);
        }
      }
      if (s.startsWith('_Z') || (s.length > 3 && /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(s))) {
        if (!functions.has(s)) {
          functions.set(s, { name: s, isBitcodeExtracted: true, instructions: [] });
        }
      }
    }

    return {
      format: 'llvm-bitcode',
      filePath,
      isBitcode: true,
      triple: strings.find((s) => s.includes('-linux-') || s.includes('-apple-') || s.includes('-windows-')) || 'unknown',
      datalayout: strings.find((s) => s.startsWith('e-m:')) || '',
      functions,
      imports: Array.from(imports),
      strings,
      dangerousCalls,
    };
  }

  _parseTextIr(text, filePath) {
    const lines = text.split(/\r?\n/);
    const module = {
      format: 'llvm-ir-text',
      filePath,
      isBitcode: false,
      triple: '',
      datalayout: '',
      globals: new Map(),
      functions: new Map(),
      declarations: new Map(),
      lines,
    };

    let currentFunction = null;
    let currentBlock = null;

    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const rawLine = lines[i];
      const commentIdx = rawLine.indexOf(';');
      const line = (commentIdx !== -1 ? rawLine.slice(0, commentIdx) : rawLine).trim();

      if (!line) continue;

      // Module headers
      if (line.startsWith('target triple =')) {
        const m = line.match(/target triple\s*=\s*"([^"]+)"/);
        if (m) module.triple = m[1];
        continue;
      }
      if (line.startsWith('target datalayout =')) {
        const m = line.match(/target datalayout\s*=\s*"([^"]+)"/);
        if (m) module.datalayout = m[1];
        continue;
      }

      // External declarations
      if (line.startsWith('declare ')) {
        const m = line.match(/declare\s+.*@([a-zA-Z0-9_.]+)\s*\(([^)]*)\)/);
        if (m) {
          module.declarations.set(m[1], {
            name: m[1],
            params: m[2].trim(),
            line: lineNum,
          });
        }
        continue;
      }

      // Global variables
      if (line.startsWith('@') && line.includes('=')) {
        const m = line.match(/^@([a-zA-Z0-9_.]+)\s*=\s*(.*)$/);
        if (m) {
          module.globals.set(m[1], {
            name: m[1],
            def: m[2],
            line: lineNum,
          });
        }
        continue;
      }

      // Function definition start
      if (line.startsWith('define ')) {
        const m = line.match(/define\s+(?:(?:dso_local|internal|external|linkonce_odr)\s+)*([^\s@]+)\s+@([a-zA-Z0-9_.]+)\s*\(([^)]*)\)/);
        if (m) {
          const retType = m[1];
          const funcName = m[2];
          const rawParams = m[3];
          currentFunction = {
            name: funcName,
            returnType: retType,
            params: rawParams ? rawParams.split(',').map((p) => p.trim()) : [],
            startLine: lineNum,
            endLine: lineNum,
            blocks: new Map(),
            instructions: [],
            allocas: new Map(),
            calls: [],
            geps: [],
          };
          currentBlock = { name: 'entry', instructions: [] };
          currentFunction.blocks.set('entry', currentBlock);
          module.functions.set(funcName, currentFunction);
        }
        continue;
      }

      // Function definition end
      if (line === '}' && currentFunction) {
        currentFunction.endLine = lineNum;
        currentFunction = null;
        currentBlock = null;
        continue;
      }

      // Inside function body
      if (currentFunction) {
        // Label declaration (Basic block)
        if (line.endsWith(':')) {
          const blockName = line.slice(0, -1).trim();
          currentBlock = { name: blockName, instructions: [] };
          currentFunction.blocks.set(blockName, currentBlock);
          continue;
        }

        const instr = this._parseInstruction(line, lineNum, currentBlock?.name || 'entry');
        if (instr) {
          currentFunction.instructions.push(instr);
          if (currentBlock) currentBlock.instructions.push(instr);

          if (instr.type === 'alloca') {
            currentFunction.allocas.set(instr.dest, instr);
          } else if (instr.type === 'call') {
            currentFunction.calls.push(instr);
          } else if (instr.type === 'getelementptr') {
            currentFunction.geps.push(instr);
          }
        }
      }
    }

    return module;
  }

  _parseInstruction(line, lineNum, blockName) {
    const instr = {
      raw: line,
      line: lineNum,
      block: blockName,
      type: 'unknown',
      dest: null,
    };

    // Check for assignment: %dest = opcode ...
    let opStr = line;
    const assignMatch = line.match(/^%([a-zA-Z0-9_.]+)\s*=\s*(.*)$/);
    if (assignMatch) {
      instr.dest = assignMatch[1];
      opStr = assignMatch[2].trim();
    }

    const firstWord = opStr.split(/\s+/)[0];

    if (firstWord === 'alloca') {
      instr.type = 'alloca';
      // %1 = alloca [10 x i8], align 1
      const arrMatch = opStr.match(/alloca\s+\[(\d+)\s+x\s+([^\]]+)\]/);
      if (arrMatch) {
        instr.isArray = true;
        instr.elementCount = parseInt(arrMatch[1], 10);
        instr.elementType = arrMatch[2].trim();
      } else {
        const typeMatch = opStr.match(/alloca\s+([^,]+)/);
        instr.allocatedType = typeMatch ? typeMatch[1].trim() : 'i8';
      }
    } else if (firstWord === 'getelementptr') {
      instr.type = 'getelementptr';
      instr.isInbounds = opStr.includes('inbounds');
      // getelementptr inbounds [10 x i8], [10 x i8]* %1, i64 0, i64 12
      const ptrMatch = opStr.match(/(?:getelementptr\s+(?:inbounds\s+)?[^,]+,\s*[^,]+\s+%([a-zA-Z0-9_.]+))/);
      if (ptrMatch) instr.basePtr = ptrMatch[1];
      
      // Extract constant indices
      const indices = [];
      const idxMatches = opStr.matchAll(/i\d+\s+(-?\d+)/g);
      for (const m of idxMatches) {
        indices.push(parseInt(m[1], 10));
      }
      instr.indices = indices;
    } else if (firstWord === 'call' || firstWord === 'tail') {
      instr.type = 'call';
      const callMatch = opStr.match(/call\s+(?:[^\s@]+\s+)?@([a-zA-Z0-9_.]+)\s*\((.*)\)/);
      if (callMatch) {
        instr.callee = callMatch[1];
        instr.argsRaw = callMatch[2];
        instr.args = this._extractArgs(callMatch[2]);
      }
    } else if (firstWord === 'load') {
      instr.type = 'load';
      const ptrMatch = opStr.match(/load\s+[^,]+,\s*[^,]+\s+(%[a-zA-Z0-9_.]+|@[a-zA-Z0-9_.]+)/);
      if (ptrMatch) instr.sourcePtr = ptrMatch[1].slice(1);
    } else if (firstWord === 'store') {
      instr.type = 'store';
      // store i8* %val, i8** %ptr
      const storeMatch = opStr.match(/store\s+[^,]+\s+(%[a-zA-Z0-9_.]+|@[a-zA-Z0-9_.]+|null|\d+),\s*[^,]+\s+(%[a-zA-Z0-9_.]+|@[a-zA-Z0-9_.]+|null)/);
      if (storeMatch) {
        instr.val = storeMatch[1];
        instr.targetPtr = storeMatch[2].startsWith('%') ? storeMatch[2].slice(1) : storeMatch[2];
      }
    } else if (firstWord === 'bitcast') {
      instr.type = 'bitcast';
    } else if (firstWord === 'ret') {
      instr.type = 'ret';
    } else if (firstWord === 'br') {
      instr.type = 'br';
    }

    return instr;
  }

  _extractArgs(argsStr) {
    if (!argsStr || !argsStr.trim()) return [];
    return argsStr.split(',').map((part) => {
      const p = part.trim();
      const match = p.match(/(?:[^\s]+)\s+(%[a-zA-Z0-9_.]+|@[a-zA-Z0-9_.]+|null|[-]?\d+)/);
      return match ? match[1] : p;
    });
  }
}

/**
 * Security Auditor for LLVM IR modules.
 */
export function auditLlvmIr(irModule, options = {}) {
  const findings = [];
  const filePath = irModule.filePath || 'anonymous.ll';

  if (irModule.isBitcode) {
    // Audit bitcode dangerous symbols
    for (const call of irModule.dangerousCalls || []) {
      if (['strcpy', 'gets', 'sprintf'].includes(call)) {
        findings.push({
          ruleId: 'IR-SEC-005',
          title: `Bitcode Unbounded Memory Function Reference (@${call})`,
          file: filePath,
          line: 1,
          cwe: 'CWE-120',
          owasp: 'A08:2026-Software-Integrity-Failures',
          severity: 'HIGH',
          cvss: calculateCvss31({
            attackVector: 'NETWORK',
            attackComplexity: 'LOW',
            privilegesRequired: 'NONE',
            userInteraction: 'NONE',
            scope: 'UNCHANGED',
            confidentiality: 'HIGH',
            integrity: 'HIGH',
            availability: 'HIGH',
          }),
          message: `Compiled LLVM Bitcode imports dangerous unbounded memory function '@${call}'.`,
          target: 'LLVM_BITCODE',
        });
      } else if (call === 'system') {
        findings.push({
          ruleId: 'IR-SEC-006',
          title: 'Bitcode Shell Execution Function Reference (@system)',
          file: filePath,
          line: 1,
          cwe: 'CWE-78',
          owasp: 'A05:2026-Injection',
          severity: 'HIGH',
          cvss: calculateCvss31({
            attackVector: 'NETWORK',
            attackComplexity: 'LOW',
            privilegesRequired: 'LOW',
            userInteraction: 'NONE',
            scope: 'UNCHANGED',
            confidentiality: 'HIGH',
            integrity: 'HIGH',
            availability: 'HIGH',
          }),
          message: `Compiled LLVM Bitcode imports shell command invocation function '@system'.`,
          target: 'LLVM_BITCODE',
        });
      }
    }
    return findings;
  }

  // Audit Text IR Functions
  for (const [funcName, func] of irModule.functions.entries()) {
    const freedPointers = new Map(); // pointer name -> line freed
    const allocatedPointers = new Set(); // pointer name

    for (const instr of func.instructions) {
      // Rule IR-SEC-001: Out-of-bounds constant GEP offset vs alloca array bounds
      if (instr.type === 'getelementptr' && instr.basePtr) {
        const allocaTarget = func.allocas.get(instr.basePtr);
        if (allocaTarget && allocaTarget.isArray && instr.indices && instr.indices.length >= 2) {
          const accessedIndex = instr.indices[instr.indices.length - 1];
          if (accessedIndex >= allocaTarget.elementCount || accessedIndex < 0) {
            findings.push({
              ruleId: 'IR-SEC-001',
              title: `LLVM IR Out-of-Bounds GEP Offset in @${funcName}`,
              file: filePath,
              line: instr.line,
              function: funcName,
              cwe: 'CWE-125',
              owasp: 'A08:2026-Software-Integrity-Failures',
              severity: 'HIGH',
              cvss: calculateCvss31({
                attackVector: 'LOCAL',
                attackComplexity: 'LOW',
                privilegesRequired: 'NONE',
                userInteraction: 'NONE',
                scope: 'UNCHANGED',
                confidentiality: 'HIGH',
                integrity: 'HIGH',
                availability: 'HIGH',
              }),
              message: `GetElementPtr accesses index ${accessedIndex} on array of size ${allocaTarget.elementCount} in function '@${funcName}'.`,
              instruction: instr.raw,
              target: 'LLVM_IR',
            });
          }
        }
      }

      // Track pointer allocation
      if (instr.type === 'call') {
        const callee = instr.callee || '';
        if (callee === 'malloc' || callee === 'calloc' || callee.includes('_malloc')) {
          if (instr.dest) allocatedPointers.add(instr.dest);
        }

        // Rule IR-SEC-005: Unbounded functions (@strcpy, @sprintf, @gets)
        if (['strcpy', 'sprintf', 'gets', 'strcat'].includes(callee)) {
          findings.push({
            ruleId: 'IR-SEC-005',
            title: `LLVM IR Dangerous Function Call (@${callee}) in @${funcName}`,
            file: filePath,
            line: instr.line,
            function: funcName,
            cwe: 'CWE-120',
            owasp: 'A08:2026-Software-Integrity-Failures',
            severity: 'HIGH',
            cvss: calculateCvss31({
              attackVector: 'NETWORK',
              attackComplexity: 'LOW',
              privilegesRequired: 'NONE',
              userInteraction: 'NONE',
              scope: 'UNCHANGED',
              confidentiality: 'HIGH',
              integrity: 'HIGH',
              availability: 'HIGH',
            }),
            message: `Retained call to unsafe unbounded function '@${callee}' in function '@${funcName}'.`,
            instruction: instr.raw,
            target: 'LLVM_IR',
          });
        }

        // Rule IR-SEC-006: Dangerous command injection (@system)
        if (callee === 'system' || callee === 'popen') {
          findings.push({
            ruleId: 'IR-SEC-006',
            title: `LLVM IR Shell Command Invocation (@${callee}) in @${funcName}`,
            file: filePath,
            line: instr.line,
            function: funcName,
            cwe: 'CWE-78',
            owasp: 'A05:2026-Injection',
            severity: 'HIGH',
            cvss: calculateCvss31({
              attackVector: 'NETWORK',
              attackComplexity: 'LOW',
              privilegesRequired: 'LOW',
              userInteraction: 'NONE',
              scope: 'UNCHANGED',
              confidentiality: 'HIGH',
              integrity: 'HIGH',
              availability: 'HIGH',
            }),
            message: `Retained call to shell execution function '@${callee}' in function '@${funcName}'.`,
            instruction: instr.raw,
            target: 'LLVM_IR',
          });
        }

        // Rule IR-SEC-002 & IR-SEC-003: Double Free & Use-After-Free
        if (callee === 'free' || callee.includes('_free')) {
          const freedArg = instr.args && instr.args[0] ? instr.args[0].replace(/^%/, '') : null;
          if (freedArg) {
            if (freedPointers.has(freedArg)) {
              findings.push({
                ruleId: 'IR-SEC-003',
                title: `LLVM IR Double Free on %${freedArg} in @${funcName}`,
                file: filePath,
                line: instr.line,
                function: funcName,
                cwe: 'CWE-415',
                owasp: 'A08:2026-Software-Integrity-Failures',
                severity: 'CRITICAL',
                cvss: calculateCvss31({
                  attackVector: 'LOCAL',
                  attackComplexity: 'LOW',
                  privilegesRequired: 'NONE',
                  userInteraction: 'NONE',
                  scope: 'UNCHANGED',
                  confidentiality: 'HIGH',
                  integrity: 'HIGH',
                  availability: 'HIGH',
                }),
                message: `Pointer '%${freedArg}' freed again at line ${instr.line} after prior deallocation at line ${freedPointers.get(freedArg)}.`,
                instruction: instr.raw,
                target: 'LLVM_IR',
              });
            } else {
              freedPointers.set(freedArg, instr.line);
            }
          }
        }
      }

      // Check load/store against freed pointers (Use-After-Free)
      if (instr.type === 'load' && instr.sourcePtr && freedPointers.has(instr.sourcePtr)) {
        findings.push({
          ruleId: 'IR-SEC-002',
          title: `LLVM IR Use-After-Free Load on %${instr.sourcePtr} in @${funcName}`,
          file: filePath,
          line: instr.line,
          function: funcName,
          cwe: 'CWE-416',
          owasp: 'A08:2026-Software-Integrity-Failures',
          severity: 'CRITICAL',
          cvss: calculateCvss31({
            attackVector: 'LOCAL',
            attackComplexity: 'LOW',
            privilegesRequired: 'NONE',
            userInteraction: 'NONE',
            scope: 'UNCHANGED',
            confidentiality: 'HIGH',
            integrity: 'HIGH',
            availability: 'HIGH',
          }),
          message: `Dereference load of pointer '%${instr.sourcePtr}' after deallocation at line ${freedPointers.get(instr.sourcePtr)}.`,
          instruction: instr.raw,
          target: 'LLVM_IR',
        });
      }

      if (instr.type === 'store' && instr.targetPtr && freedPointers.has(instr.targetPtr)) {
        findings.push({
          ruleId: 'IR-SEC-002',
          title: `LLVM IR Use-After-Free Store on %${instr.targetPtr} in @${funcName}`,
          file: filePath,
          line: instr.line,
          function: funcName,
          cwe: 'CWE-416',
          owasp: 'A08:2026-Software-Integrity-Failures',
          severity: 'CRITICAL',
          cvss: calculateCvss31({
            attackVector: 'LOCAL',
            attackComplexity: 'LOW',
            privilegesRequired: 'NONE',
            userInteraction: 'NONE',
            scope: 'UNCHANGED',
            confidentiality: 'HIGH',
            integrity: 'HIGH',
            availability: 'HIGH',
          }),
          message: `Dereference store to pointer '%${instr.targetPtr}' after deallocation at line ${freedPointers.get(instr.targetPtr)}.`,
          instruction: instr.raw,
          target: 'LLVM_IR',
        });
      }

      // Rule IR-SEC-004: Direct Null Dereference
      if (instr.type === 'store' && instr.targetPtr === 'null') {
        findings.push({
          ruleId: 'IR-SEC-004',
          title: `LLVM IR Null Pointer Store in @${funcName}`,
          file: filePath,
          line: instr.line,
          function: funcName,
          cwe: 'CWE-476',
          owasp: 'A08:2026-Software-Integrity-Failures',
          severity: 'MEDIUM',
          cvss: calculateCvss31({
            attackVector: 'LOCAL',
            attackComplexity: 'LOW',
            privilegesRequired: 'NONE',
            userInteraction: 'NONE',
            scope: 'UNCHANGED',
            confidentiality: 'NONE',
            integrity: 'NONE',
            availability: 'HIGH',
          }),
          message: `Immediate store to null pointer literal in function '@${funcName}'.`,
          instruction: instr.raw,
          target: 'LLVM_IR',
        });
      }
    }
  }

  return findings;
}

export function parseLlvmIr(input, filePath) {
  const parser = new LlvmIrParser();
  return parser.parse(input, filePath);
}
